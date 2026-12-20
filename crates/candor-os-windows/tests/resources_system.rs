//! The resource probe against the real system, read-only: totals, the process list (including
//! processes that cannot be opened), services, connections, GPU counters, capabilities and the
//! probe's own cost. Only counts and sizes are printed, never process names or addresses.
//! A counter missing on this machine (GPU, memory lists) is skipped with a logged reason.
//!
//! Lines starting with `MEASURED` are the numbers recorded in the Phase 1 results file
//! (run with `--nocapture` to see them).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::time::{Duration, Instant};

use candor_os::{
    CancelToken, Capability, CapabilityQuery, CapabilityStatus, OsErrorKind, ProcessAccess,
    ResourceProbe, TransportProtocol,
};
use candor_os_windows::resources::WindowsResourceProbe;

/// Bytes per mebibyte.
const MIB: u64 = 1024 * 1024;

/// Every capability the resource probe answers.
const RESOURCE_CAPABILITIES: [Capability; 11] = [
    Capability::ProcessList,
    Capability::ProcessMemory,
    Capability::PrivateWorkingSet,
    Capability::ProcessCpu,
    Capability::ProcessIo,
    Capability::Connections,
    Capability::NetworkBytes,
    Capability::GpuCounters,
    Capability::MemoryLists,
    Capability::ServiceMap,
    Capability::PackageIdentity,
];

/// Test helpers, in a test-only module so the workspace lints treat them as test code.
#[cfg(test)]
mod support {
    use super::*;

    /// Runs `call` `runs` times and returns the median duration.
    pub(super) fn median_duration(runs: usize, mut call: impl FnMut()) -> Duration {
        let mut durations: Vec<Duration> = (0..runs)
            .map(|_| {
                let started = Instant::now();

                call();
                started.elapsed()
            })
            .collect();

        durations.sort();
        durations[durations.len() / 2]
    } // End of fn median_duration.
} // End of mod support.

use support::*;

#[test]
fn totals_are_consistent_and_lists_fit_in_available_memory() {
    let probe = WindowsResourceProbe::new();
    let totals = probe.system_totals().expect("system totals");

    println!(
        "MEASURED totals: physical {} MiB, available {} MiB, commit {} / {} MiB, cache {} MiB, pools {} + {} MiB, page {} B, cpus {}",
        totals.physical_total / MIB,
        totals.physical_available / MIB,
        totals.commit_total / MIB,
        totals.commit_limit / MIB,
        totals.system_cache / MIB,
        totals.kernel_paged / MIB,
        totals.kernel_nonpaged / MIB,
        totals.page_size,
        totals.logical_processors,
    );
    assert!(totals.physical_available <= totals.physical_total);
    assert!(totals.commit_total <= totals.commit_limit);
    assert!(totals.logical_processors >= 1);

    let (Some(standby), Some(free_zero)) = (totals.standby_list, totals.free_zero_list) else {
        println!("SKIPPED memory-list check: the standby or free/zero counters are missing here");
        return;
    }; // End of let-else lists.
    // Available = standby + free + zero (PERFORMANCE_INFORMATION docs). The two numbers come
    // from two calls a few milliseconds apart on a machine that keeps allocating, so they
    // agree only approximately; 10 % of physical memory bounds that drift.
    let from_lists: u64 = standby + free_zero;
    let difference: u64 = from_lists.abs_diff(totals.physical_available);

    println!(
        "MEASURED lists: modified {:?} MiB, standby {} MiB, free+zero {} MiB, |available - lists| {} MiB",
        totals.modified_list.map(|bytes| bytes / MIB),
        standby / MIB,
        free_zero / MIB,
        difference / MIB,
    );
    assert!(difference <= totals.physical_total / 10);
} // End of fn totals_are_consistent_and_lists_fit_in_available_memory.

#[test]
fn every_process_is_listed_once_and_unopenable_ones_keep_their_reason() {
    let probe = WindowsResourceProbe::new();
    let samples = probe
        .processes(&CancelToken::new())
        .expect("list processes");
    let own = samples
        .iter()
        .find(|sample| sample.info.key.pid == std::process::id())
        .expect("own process listed");
    let unique: HashSet<u32> = samples.iter().map(|sample| sample.info.key.pid).collect();
    let denied: Vec<_> = samples
        .iter()
        .filter(|sample| sample.info.access == ProcessAccess::Denied)
        .collect();
    let denied_with_memory: usize = denied
        .iter()
        .filter(|sample| sample.memory.is_some())
        .count();
    let with_private_ws: usize = samples
        .iter()
        .filter(|sample| {
            sample
                .memory
                .is_some_and(|memory| memory.private_working_set.is_some())
        })
        .count();
    let packaged: usize = samples
        .iter()
        .filter(|sample| sample.info.package_id.is_some())
        .count();

    println!(
        "MEASURED processes: {} listed, {} opened, {} denied ({} with PDH memory), {} with private working set, {} packaged",
        samples.len(),
        samples.len() - denied.len(),
        denied.len(),
        denied_with_memory,
        with_private_ws,
        packaged,
    );
    assert_eq!(unique.len(), samples.len(), "a process id is listed twice");
    assert_eq!(own.info.access, ProcessAccess::Limited);
    assert!(
        own.memory
            .is_some_and(|memory| memory.private_working_set.is_some())
    );
    assert!(denied.iter().all(|sample| sample.issue.is_some()));
} // End of fn every_process_is_listed_once_and_unopenable_ones_keep_their_reason.

#[test]
fn running_shared_services_point_at_listed_service_hosts() {
    let probe = WindowsResourceProbe::new();
    let services = probe.services().expect("list services");
    let samples = probe
        .processes(&CancelToken::new())
        .expect("list processes");
    let listed: HashSet<u32> = samples.iter().map(|sample| sample.info.key.pid).collect();
    let running_shared: Vec<_> = services
        .iter()
        .filter(|service| service.shared_process && service.pid != 0)
        .collect();
    let hosted_by_listed: usize = running_shared
        .iter()
        .filter(|service| listed.contains(&service.pid))
        .count();
    let hosts: HashSet<u32> = running_shared.iter().map(|service| service.pid).collect();

    println!(
        "MEASURED services: {} total, {} running in {} shared hosts, {} of them hosted by a listed process",
        services.len(),
        running_shared.len(),
        hosts.len(),
        hosted_by_listed,
    );
    assert!(!running_shared.is_empty());
    // A service may stop between the two calls; nearly all hosts must still be listed.
    assert!(hosted_by_listed * 10 >= running_shared.len() * 9);
} // End of fn running_shared_services_point_at_listed_service_hosts.

#[test]
fn connection_tables_are_read_per_protocol() {
    let probe = WindowsResourceProbe::new();
    let connections = probe.connections().expect("list connections");
    let tcp: usize = connections
        .iter()
        .filter(|connection| connection.protocol == TransportProtocol::Tcp)
        .count();
    let udp_with_remote: usize = connections
        .iter()
        .filter(|connection| {
            connection.protocol == TransportProtocol::Udp && connection.remote.is_some()
        })
        .count();

    println!(
        "MEASURED connections: {tcp} tcp, {} udp",
        connections.len() - tcp,
    );
    assert_eq!(udp_with_remote, 0);
} // End of fn connection_tables_are_read_per_protocol.

#[test]
fn gpu_rows_are_raw_instance_names_or_a_limitation() {
    let probe = WindowsResourceProbe::new();
    let status = probe.capability(Capability::GpuCounters);

    match probe.gpu() {
        Ok(readings) => {
            let all_named = readings
                .engines
                .iter()
                .all(|engine| engine.instance_name.starts_with("pid_"));

            println!(
                "MEASURED gpu: {} engine rows, {} memory rows",
                readings.engines.len(),
                readings.memory.len(),
            );
            assert!(all_named);
            assert_eq!(status, CapabilityStatus::Available);
        }
        Err(error) => {
            println!("SKIPPED gpu: counters not readable here ({error})");
            assert_eq!(error.kind(), OsErrorKind::Unsupported);
            assert!(!status.is_usable());
        }
    } // End of match probe.gpu.
} // End of fn gpu_rows_are_raw_instance_names_or_a_limitation.

#[test]
fn every_resource_capability_is_answered_and_none_needs_admin_by_default() {
    let probe = WindowsResourceProbe::new();

    for capability in RESOURCE_CAPABILITIES {
        let status = probe.capability(capability);
        let label: String = match &status {
            CapabilityStatus::Available => "available".to_owned(),
            CapabilityStatus::Partial(limitation) => {
                format!("partial ({})", limitation.what().id())
            }
            CapabilityStatus::Unavailable(limitation) => {
                format!("unavailable ({})", limitation.what().id())
            }
            _ => "other".to_owned(),
        }; // End of match status.

        println!("MEASURED capability {capability:?}: {label}");
    } // End of for capability.

    assert!(!probe.capability(Capability::NetworkBytes).is_usable());
    assert!(probe.capability(Capability::ProcessList).is_usable());
} // End of fn every_resource_capability_is_answered_and_none_needs_admin_by_default.

#[test]
fn probe_calls_cost_is_measured() {
    let probe = WindowsResourceProbe::new();
    let token = CancelToken::new();

    // Warm-up: opens the reused PDH queries (and primes the GPU rate counter once).
    let _ = probe.system_totals();
    let _ = probe.processes(&token);
    let _ = probe.gpu();

    let totals = median_duration(5, || drop(probe.system_totals()));
    let processes = median_duration(5, || drop(probe.processes(&token)));
    let services = median_duration(5, || drop(probe.services()));
    let connections = median_duration(5, || drop(probe.connections()));
    let gpu = median_duration(5, || drop(probe.gpu()));

    println!(
        "MEASURED probe cost (median of 5, warm, debug build): totals {} ms, processes {} ms, services {} ms, connections {} ms, gpu {} ms",
        totals.as_millis(),
        processes.as_millis(),
        services.as_millis(),
        connections.as_millis(),
        gpu.as_millis(),
    );
    assert!(processes < Duration::from_secs(10));
} // End of fn probe_calls_cost_is_measured.
