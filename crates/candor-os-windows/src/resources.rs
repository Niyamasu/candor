//! `WindowsResourceProbe`: the `ResourceProbe` implementation composed from the process,
//! totals, connection, GPU and service readers in this crate.
//!
//! The probe keeps one PDH query per counter family (process-memory fallback, memory lists,
//! GPU), opened on first use and reused for every later sample, so each sampling interval
//! pays for a collection only. Everything is read-only and needs no administrator rights;
//! what would need them (network bytes) is answered as a Limitation by
//! [`CapabilityQuery::capability`].

use std::sync::{Mutex, PoisonError};

use candor_os::{
    CancelToken, Capability, CapabilityQuery, CapabilityStatus, Connection, GpuReadings,
    Limitation, LimitationSeverity, Message, OsError, OsErrorKind, ProcessSample, ResourceProbe,
    ServiceInfo, SystemTotals,
};

use crate::connections::list_connections;
use crate::gpu::GpuSampler;
use crate::processes::{ProcessMemoryFallback, list_processes, supports_private_working_set};
use crate::services::{can_enumerate_services, list_services};
use crate::system_totals::{ListCoverage, MemoryListSampler, MemoryLists, read_base_totals};

/// The Windows resource probe: processes, memory, CPU, I/O, connections, services, GPU and
/// system totals, read-only and without administrator rights.
#[derive(Debug, Default)]
pub struct WindowsResourceProbe {
    memory_fallback: Mutex<Option<ProcessMemoryFallback>>,
    memory_lists: Mutex<Option<MemoryListSampler>>,
    gpu: Mutex<Option<GpuSampler>>,
} // End of struct WindowsResourceProbe.

impl WindowsResourceProbe {
    /// Creates a probe; PDH queries are opened on first use.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Reads the memory lists; `None` when the counters are missing or unreadable (the
    /// totals are still complete without them, and the capability answer says why).
    fn read_memory_lists(&self) -> Option<MemoryLists> {
        with_lazy(
            &self.memory_lists,
            MemoryListSampler::open,
            MemoryListSampler::read,
        )
        .ok()
    } // End of fn read_memory_lists.

    /// Fills missing memory counters from PDH. A failure leaves those processes without
    /// memory counters; each already carries its own `issue`, so nothing is hidden.
    fn fill_missing_memory(&self, samples: &mut [ProcessSample]) {
        let filled: Result<(), OsError> = with_lazy(
            &self.memory_fallback,
            ProcessMemoryFallback::open,
            |fallback| fallback.fill_missing(samples),
        );

        // Dropped on purpose: the affected samples keep `memory: None` and their own issue.
        drop(filled);
    } // End of fn fill_missing_memory.

    /// Answers the GPU capability by opening (and keeping) the GPU query.
    fn gpu_status(&self) -> CapabilityStatus {
        let opened: Result<(), OsError> = with_lazy(&self.gpu, GpuSampler::open, |_| Ok(()));

        match opened {
            Ok(()) => CapabilityStatus::Available,
            Err(error) => CapabilityStatus::Unavailable(gpu_limitation(&error)),
        } // End of match opened.
    } // End of fn gpu_status.

    /// Answers the memory-list capability from the counters that exist here.
    fn memory_lists_status(&self) -> CapabilityStatus {
        let coverage: Result<ListCoverage, OsError> =
            with_lazy(&self.memory_lists, MemoryListSampler::open, |sampler| {
                Ok(sampler.coverage())
            });

        match coverage {
            Ok(ListCoverage::Full) => CapabilityStatus::Available,
            Ok(ListCoverage::Partial) => {
                CapabilityStatus::Partial(memory_lists_limitation(LimitationSeverity::Partial))
            }
            Ok(ListCoverage::None) | Err(_) => CapabilityStatus::Unavailable(
                memory_lists_limitation(LimitationSeverity::Unavailable),
            ),
        } // End of match coverage.
    } // End of fn memory_lists_status.
} // End of impl WindowsResourceProbe.

impl ResourceProbe for WindowsResourceProbe {
    fn system_totals(&self) -> Result<SystemTotals, OsError> {
        let mut totals: SystemTotals = read_base_totals()?;

        if let Some(lists) = self.read_memory_lists() {
            lists.apply_to(&mut totals);
        } // End of if let lists.

        Ok(totals)
    } // End of fn system_totals.

    fn processes(&self, cancel: &CancelToken) -> Result<Vec<ProcessSample>, OsError> {
        let mut samples: Vec<ProcessSample> = list_processes(cancel)?;

        self.fill_missing_memory(&mut samples);
        Ok(samples)
    } // End of fn processes.

    fn services(&self) -> Result<Vec<ServiceInfo>, OsError> {
        list_services()
    } // End of fn services.

    fn connections(&self) -> Result<Vec<Connection>, OsError> {
        list_connections()
    } // End of fn connections.

    fn gpu(&self) -> Result<GpuReadings, OsError> {
        with_lazy(&self.gpu, GpuSampler::open, GpuSampler::read)
    } // End of fn gpu.
} // End of impl ResourceProbe for WindowsResourceProbe.

impl CapabilityQuery for WindowsResourceProbe {
    fn capability(&self, capability: Capability) -> CapabilityStatus {
        match capability {
            Capability::ProcessList
            | Capability::ProcessMemory
            | Capability::Connections
            | Capability::PackageIdentity => CapabilityStatus::Available,
            Capability::PrivateWorkingSet => private_working_set_status(),
            Capability::ProcessCpu | Capability::ProcessIo => {
                CapabilityStatus::Partial(protected_processes_limitation())
            }
            Capability::NetworkBytes => CapabilityStatus::Unavailable(network_bytes_limitation()),
            Capability::GpuCounters => self.gpu_status(),
            Capability::MemoryLists => self.memory_lists_status(),
            Capability::ServiceMap => service_map_status(),
            _ => CapabilityStatus::Unavailable(not_a_resource_limitation()),
        } // End of match capability.
    } // End of fn capability.
} // End of impl CapabilityQuery for WindowsResourceProbe.

/// Runs `use_it` on the value in `slot`, opening it first when the slot is empty. A value
/// that fails to open is not stored, so the next call tries again. A poisoned lock is
/// recovered: the slot holds only a PDH query, which stays usable after a panic elsewhere.
fn with_lazy<T, R>(
    slot: &Mutex<Option<T>>,
    open: fn() -> Result<T, OsError>,
    use_it: impl FnOnce(&mut T) -> Result<R, OsError>,
) -> Result<R, OsError> {
    let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
    let value: &mut T = match guard.take() {
        Some(existing) => guard.insert(existing),
        None => guard.insert(open()?),
    }; // End of match guard.take.

    use_it(value)
} // End of fn with_lazy.

/// The private working set comes from EX2 where the build has it, else from PDH.
fn private_working_set_status() -> CapabilityStatus {
    let has_ex2: bool = supports_private_working_set();

    if has_ex2 {
        CapabilityStatus::Available
    } else {
        let limitation = Limitation::new(
            Message::new("os-resources-private-ws-what"),
            Message::new("os-resources-private-ws-why"),
            LimitationSeverity::Info,
        )
        .with_how_to_enable(Message::new("os-resources-private-ws-how"));

        CapabilityStatus::Partial(limitation)
    } // End of if has_ex2.
} // End of fn private_working_set_status.

/// The service map needs the service control manager's enumeration right.
fn service_map_status() -> CapabilityStatus {
    let can_enumerate: bool = can_enumerate_services();

    if can_enumerate {
        CapabilityStatus::Available
    } else {
        let limitation = Limitation::new(
            Message::new("os-resources-services-what"),
            Message::new("os-resources-services-why"),
            LimitationSeverity::Unavailable,
        );

        CapabilityStatus::Unavailable(limitation)
    } // End of if can_enumerate.
} // End of fn service_map_status.

/// Protected processes keep CPU and I/O counters from a standard user.
fn protected_processes_limitation() -> Limitation {
    Limitation::new(
        Message::new("os-resources-protected-what"),
        Message::new("os-resources-protected-why"),
        LimitationSeverity::Partial,
    )
} // End of fn protected_processes_limitation.

/// Network bytes need an elevated kernel trace, which default commands never start.
fn network_bytes_limitation() -> Limitation {
    Limitation::new(
        Message::new("os-resources-network-bytes-what"),
        Message::new("os-resources-network-bytes-why"),
        LimitationSeverity::Unavailable,
    )
} // End of fn network_bytes_limitation.

/// Why the GPU counters cannot be used: missing here, or present but unreadable.
fn gpu_limitation(error: &OsError) -> Limitation {
    let is_missing = error.kind() == OsErrorKind::Unsupported;

    if is_missing {
        gpu_missing_limitation()
    } else {
        gpu_unreadable_limitation(error)
    } // End of if is_missing.
} // End of fn gpu_limitation.

/// The GPU counter objects do not exist on this machine.
fn gpu_missing_limitation() -> Limitation {
    Limitation::new(
        Message::new("os-resources-gpu-missing-what"),
        Message::new("os-resources-gpu-missing-why"),
        LimitationSeverity::Unavailable,
    )
    .with_how_to_enable(Message::new("os-resources-gpu-missing-how"))
} // End of fn gpu_missing_limitation.

/// The GPU counters exist but PDH refused to read them; the status code is shown.
fn gpu_unreadable_limitation(error: &OsError) -> Limitation {
    let code: i64 = i64::from(error.code().unwrap_or(0));
    let why: Message = Message::new("os-resources-gpu-unreadable-why").with_arg("code", code);

    Limitation::new(
        Message::new("os-resources-gpu-missing-what"),
        why,
        LimitationSeverity::Unavailable,
    )
} // End of fn gpu_unreadable_limitation.

/// Some or all memory-list counters are missing.
fn memory_lists_limitation(severity: LimitationSeverity) -> Limitation {
    Limitation::new(
        Message::new("os-resources-memory-lists-what"),
        Message::new("os-resources-memory-lists-why"),
        severity,
    )
} // End of fn memory_lists_limitation.

/// Storage capabilities are answered by the storage reader.
fn not_a_resource_limitation() -> Limitation {
    Limitation::new(
        Message::new("os-resources-not-resource-what"),
        Message::new("os-resources-not-resource-why"),
        LimitationSeverity::Unavailable,
    )
} // End of fn not_a_resource_limitation.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_bytes_are_unavailable_without_elevation() {
        let probe = WindowsResourceProbe::new();
        let status = probe.capability(Capability::NetworkBytes);

        assert!(!status.is_usable());
        assert_eq!(
            status.limitation().unwrap().what().id(),
            "os-resources-network-bytes-what"
        );
    } // End of fn network_bytes_are_unavailable_without_elevation.

    #[test]
    fn storage_capabilities_are_not_answered_here() {
        let probe = WindowsResourceProbe::new();

        assert!(!probe.capability(Capability::ContentRead).is_usable());
    } // End of fn storage_capabilities_are_not_answered_here.

    #[test]
    fn a_failed_open_is_not_stored_and_is_retried() {
        let slot: Mutex<Option<u32>> = Mutex::new(None);
        let failing: fn() -> Result<u32, OsError> = || {
            Err(OsError::new(
                candor_os::OsOperation::ReadGpuCounters,
                candor_os::OsTarget::System,
                OsErrorKind::Unsupported,
            ))
        };
        let working: fn() -> Result<u32, OsError> = || Ok(5);

        assert!(with_lazy(&slot, failing, |value| Ok(*value)).is_err());
        assert_eq!(with_lazy(&slot, working, |value| Ok(*value)).unwrap(), 5);
        assert_eq!(with_lazy(&slot, failing, |value| Ok(*value)).unwrap(), 5);
    } // End of fn a_failed_open_is_not_stored_and_is_retried.
} // End of mod tests.
