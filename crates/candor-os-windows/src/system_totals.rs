//! System-wide totals: physical memory, commit, system cache, kernel pools, memory lists
//! and the logical processor count.
//!
//! Sources, all without administrator rights (plan C.4):
//! - `GlobalMemoryStatusEx`: physical total and available, in bytes;
//! - `GetPerformanceInfo`: commit total and limit, system cache, kernel paged and non-paged
//!   pools and the page size (its counts are in pages and are multiplied by the page size);
//! - PDH `Memory` counters through [`MemoryListSampler`]: modified, free and zero, the three
//!   standby priorities and the resident part of the paged pool (English paths, because
//!   counter names are localized);
//! - `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)`.
//!
//! The compressed memory store is not a system total: Windows keeps it in the working set of
//! the "Memory Compression" process, which the process listing reports like any other process.
//! Undocumented `NtQuerySystemInformation` memory-list classes are not used.

use std::mem::size_of;

use candor_os::{OsError, OsOperation, OsTarget, SystemTotals};
use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetActiveProcessorCount;

use crate::error::from_windows;
use crate::pdh::{CounterId, PdhError, PdhQuery};

/// `ALL_PROCESSOR_GROUPS` (winnt.h): count processors in every group.
const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;

/// English path of the modified page list counter.
const MODIFIED_LIST_PATH: &str = r"\Memory\Modified Page List Bytes";

/// English path of the free and zero page list counter.
const FREE_ZERO_LIST_PATH: &str = r"\Memory\Free & Zero Page List Bytes";

/// English path of the resident paged pool counter (`GetPerformanceInfo` gives only the
/// committed size, part of which may be paged out).
const PAGED_POOL_RESIDENT_PATH: &str = r"\Memory\Pool Paged Resident Bytes";

/// English paths of the three standby list counters, summed into one standby number.
const STANDBY_LIST_PATHS: [&str; 3] = [
    r"\Memory\Standby Cache Reserve Bytes",
    r"\Memory\Standby Cache Normal Priority Bytes",
    r"\Memory\Standby Cache Core Bytes",
];

/// Reads the totals that need no PDH query; the memory-list fields are `None`.
///
/// # Errors
///
/// [`OsError`] with operation `ReadSystemTotals` when either memory call fails.
pub fn read_base_totals() -> Result<SystemTotals, OsError> {
    let status: MEMORYSTATUSEX = global_memory_status()?;
    let performance: PERFORMANCE_INFORMATION = performance_information()?;
    let page_size: u64 = to_u64(performance.PageSize);
    let in_bytes = |pages: usize| to_u64(pages).saturating_mul(page_size);

    Ok(SystemTotals {
        physical_total: status.ullTotalPhys,
        physical_available: status.ullAvailPhys,
        commit_total: in_bytes(performance.CommitTotal),
        commit_limit: in_bytes(performance.CommitLimit),
        system_cache: in_bytes(performance.SystemCache),
        kernel_paged: in_bytes(performance.KernelPaged),
        kernel_nonpaged: in_bytes(performance.KernelNonpaged),
        kernel_paged_resident: None,
        modified_list: None,
        standby_list: None,
        free_zero_list: None,
        page_size,
        logical_processors: logical_processor_count(),
    })
} // End of fn read_base_totals.

/// Calls `GlobalMemoryStatusEx`.
fn global_memory_status() -> Result<MEMORYSTATUSEX, OsError> {
    let size: u32 = u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(u32::MAX);
    let mut status = MEMORYSTATUSEX {
        dwLength: size,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is a valid out pointer with `dwLength` set as the API requires.
    let queried = unsafe { GlobalMemoryStatusEx(&raw mut status) };

    queried
        .map_err(|error| from_windows(OsOperation::ReadSystemTotals, OsTarget::System, &error))?;
    Ok(status)
} // End of fn global_memory_status.

/// Calls `GetPerformanceInfo`.
fn performance_information() -> Result<PERFORMANCE_INFORMATION, OsError> {
    let size: u32 = u32::try_from(size_of::<PERFORMANCE_INFORMATION>()).unwrap_or(u32::MAX);
    let mut information = PERFORMANCE_INFORMATION {
        cb: size,
        ..PERFORMANCE_INFORMATION::default()
    };
    // SAFETY: `information` is a valid out pointer and `size` is its real size.
    let queried = unsafe { GetPerformanceInfo(&raw mut information, size) };

    queried
        .map_err(|error| from_windows(OsOperation::ReadSystemTotals, OsTarget::System, &error))?;
    Ok(information)
} // End of fn performance_information.

/// The number of active logical processors in all processor groups (at least 1).
fn logical_processor_count() -> u32 {
    // SAFETY: plain value argument, no pointers.
    let count: u32 = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };

    count.max(1)
} // End of fn logical_processor_count.

/// Widens a `SIZE_T` value.
fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn to_u64.

/// The memory-list sizes one PDH collection gave; `None` where a counter is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryLists {
    /// The modified page list, in bytes.
    pub modified: Option<u64>,
    /// The three standby lists summed, in bytes (only when all three are readable).
    pub standby: Option<u64>,
    /// The free and zero page lists, in bytes.
    pub free_zero: Option<u64>,
    /// The resident part of the paged kernel pool, in bytes.
    pub paged_pool_resident: Option<u64>,
} // End of struct MemoryLists.

impl MemoryLists {
    /// Copies the list sizes into the matching `SystemTotals` fields.
    pub fn apply_to(self, totals: &mut SystemTotals) {
        totals.modified_list = self.modified;
        totals.standby_list = self.standby;
        totals.free_zero_list = self.free_zero;
        totals.kernel_paged_resident = self.paged_pool_resident;
    } // End of fn apply_to.
} // End of impl MemoryLists.

/// How many of the memory-list counters exist on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListCoverage {
    /// Modified, standby and free/zero are all readable.
    Full,
    /// Some lists are readable.
    Partial,
    /// None is readable.
    None,
} // End of enum ListCoverage.

/// One reused PDH query over the `Memory` list counters (raw counters: one collection each).
#[derive(Debug)]
pub struct MemoryListSampler {
    query: PdhQuery,
    modified: Option<CounterId>,
    free_zero: Option<CounterId>,
    standby: Option<[CounterId; 3]>,
    paged_pool_resident: Option<CounterId>,
} // End of struct MemoryListSampler.

impl MemoryListSampler {
    /// Opens the query and adds every list counter that exists here.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadSystemTotals` when the query cannot be opened.
    pub fn open() -> Result<Self, OsError> {
        let mut query: PdhQuery = PdhQuery::open().map_err(totals_error)?;
        let modified: Option<CounterId> = query.add_english_counter(MODIFIED_LIST_PATH).ok();
        let free_zero: Option<CounterId> = query.add_english_counter(FREE_ZERO_LIST_PATH).ok();
        let standby: Option<[CounterId; 3]> = add_standby_counters(&mut query);
        let paged_pool_resident: Option<CounterId> =
            query.add_english_counter(PAGED_POOL_RESIDENT_PATH).ok();

        Ok(Self {
            query,
            modified,
            free_zero,
            standby,
            paged_pool_resident,
        })
    } // End of fn open.

    /// How many of the lists this sampler can read.
    #[must_use]
    pub fn coverage(&self) -> ListCoverage {
        let found: usize = [
            self.modified.is_some(),
            self.free_zero.is_some(),
            self.standby.is_some(),
        ]
        .into_iter()
        .filter(|is_found| *is_found)
        .count();

        match found {
            3 => ListCoverage::Full,
            0 => ListCoverage::None,
            _ => ListCoverage::Partial,
        } // End of match found.
    } // End of fn coverage.

    /// Collects once and reads every available list.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadSystemTotals` when the collection fails.
    pub fn read(&mut self) -> Result<MemoryLists, OsError> {
        self.query.collect().map_err(totals_error)?;

        let modified: Option<u64> = self.modified.and_then(|id| self.single_value(id));
        let free_zero: Option<u64> = self.free_zero.and_then(|id| self.single_value(id));
        let standby: Option<u64> = self.standby.and_then(|ids| self.standby_sum(ids));
        let paged_pool_resident: Option<u64> = self
            .paged_pool_resident
            .and_then(|id| self.single_value(id));

        Ok(MemoryLists {
            modified,
            standby,
            free_zero,
            paged_pool_resident,
        })
    } // End of fn read.

    /// The value of a counter without instances.
    fn single_value(&self, id: CounterId) -> Option<u64> {
        let rows = self.query.read_integers(id).ok()?;
        let first = rows.first()?;

        u64::try_from(first.value).ok()
    } // End of fn single_value.

    /// The three standby lists summed; `None` when any is unreadable.
    fn standby_sum(&self, ids: [CounterId; 3]) -> Option<u64> {
        ids.into_iter()
            .map(|id| self.single_value(id))
            .try_fold(0_u64, |sum, value| {
                value.map(|bytes| sum.saturating_add(bytes))
            })
    } // End of fn standby_sum.
} // End of impl MemoryListSampler.

/// Adds the three standby counters; `None` unless all three exist.
fn add_standby_counters(query: &mut PdhQuery) -> Option<[CounterId; 3]> {
    let [reserve_path, normal_path, core_path] = STANDBY_LIST_PATHS;
    let reserve: CounterId = query.add_english_counter(reserve_path).ok()?;
    let normal: CounterId = query.add_english_counter(normal_path).ok()?;
    let core: CounterId = query.add_english_counter(core_path).ok()?;

    Some([reserve, normal, core])
} // End of fn add_standby_counters.

/// Maps a PDH failure while reading totals.
fn totals_error(error: PdhError) -> OsError {
    error.to_os_error(OsOperation::ReadSystemTotals)
} // End of fn totals_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_totals_are_consistent() {
        let totals = read_base_totals().unwrap();

        assert!(totals.physical_total > 0);
        assert!(totals.physical_available <= totals.physical_total);
        assert!(totals.commit_total <= totals.commit_limit);
        assert!(totals.page_size >= 4096);
        assert!(totals.logical_processors >= 1);
    } // End of fn base_totals_are_consistent.

    #[test]
    fn standby_sum_needs_every_list() {
        let mut sampler = MemoryListSampler::open().unwrap();
        let lists = sampler.read().unwrap();
        let coverage = sampler.coverage();
        let is_full = coverage == ListCoverage::Full;

        assert_eq!(lists.standby.is_some(), sampler.standby.is_some());
        if is_full {
            assert!(lists.modified.is_some() && lists.free_zero.is_some());
        } // End of if is_full.
    } // End of fn standby_sum_needs_every_list.
} // End of mod tests.
