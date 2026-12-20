//! GPU engine utilization and GPU process memory from the PDH GPU counters, returned as raw
//! instance-name rows for the core parser.
//!
//! Counters (WDDM 2.0 and later, no administrator rights): `GPU Engine(*)\Utilization
//! Percentage` (a rate counter: it needs two collections, so the first read primes the query
//! and waits [`PRIMING_INTERVAL`]) and `GPU Process Memory(*)\Dedicated Usage` and
//! `\Shared Usage`. Instance names look like `pid_1234_luid_0x0_0x1_phys_0_eng_3_engtype_3D`;
//! their format is undocumented, so this module returns them unparsed and `candor-core` parses
//! them. When the counter objects do not exist (no WDDM 2.0 driver, a VM without a GPU), opening
//! fails with kind `Unsupported`, which core shows as a Limitation.

use std::collections::HashMap;
use std::time::Duration;

use candor_os::{GpuEngineReading, GpuMemoryReading, GpuReadings, OsError, OsOperation};

use crate::pdh::{CounterId, CounterValue, PdhError, PdhQuery};

/// The wait between the two collections of the first read, so utilization has an interval.
pub const PRIMING_INTERVAL: Duration = Duration::from_millis(250);

/// English path of the per-engine utilization counter.
const ENGINE_PATH: &str = r"\GPU Engine(*)\Utilization Percentage";

/// English path of the per-process dedicated GPU memory counter.
const DEDICATED_PATH: &str = r"\GPU Process Memory(*)\Dedicated Usage";

/// English path of the per-process shared GPU memory counter.
const SHARED_PATH: &str = r"\GPU Process Memory(*)\Shared Usage";

/// One reused PDH query over the GPU counters; utilization is measured between two reads.
#[derive(Debug)]
pub struct GpuSampler {
    query: PdhQuery,
    engine: CounterId,
    dedicated: CounterId,
    shared: CounterId,
    is_primed: bool,
} // End of struct GpuSampler.

impl GpuSampler {
    /// Opens the query with the GPU counters.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadGpuCounters`; kind `Unsupported` when the GPU counter
    /// objects do not exist on this machine.
    pub fn open() -> Result<Self, OsError> {
        let mut query: PdhQuery = PdhQuery::open().map_err(gpu_error)?;
        let engine: CounterId = query.add_english_counter(ENGINE_PATH).map_err(gpu_error)?;
        let dedicated: CounterId = query
            .add_english_counter(DEDICATED_PATH)
            .map_err(gpu_error)?;
        let shared: CounterId = query.add_english_counter(SHARED_PATH).map_err(gpu_error)?;

        Ok(Self {
            query,
            engine,
            dedicated,
            shared,
            is_primed: false,
        })
    } // End of fn open.

    /// Reads utilization since the previous read (or over [`PRIMING_INTERVAL`] the first time)
    /// and the current GPU memory per process.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadGpuCounters` when a collection or read fails.
    pub fn read(&mut self) -> Result<GpuReadings, OsError> {
        self.prime_once()?;
        self.query.collect().map_err(gpu_error)?;

        let engines: Vec<GpuEngineReading> = self.read_engines()?;
        let memory: Vec<GpuMemoryReading> = self.read_memory()?;

        Ok(GpuReadings { engines, memory })
    } // End of fn read.

    /// Takes the first collection of the rate counter and waits one priming interval.
    fn prime_once(&mut self) -> Result<(), OsError> {
        let needs_priming = !self.is_primed;

        if needs_priming {
            self.query.collect().map_err(gpu_error)?;
            std::thread::sleep(PRIMING_INTERVAL);
            self.is_primed = true;
        } // End of if needs_priming.

        Ok(())
    } // End of fn prime_once.

    /// The engine utilization rows.
    fn read_engines(&self) -> Result<Vec<GpuEngineReading>, OsError> {
        let rows: Vec<CounterValue<f64>> =
            self.query.read_doubles(self.engine).map_err(gpu_error)?;
        let engines: Vec<GpuEngineReading> = rows
            .into_iter()
            .map(|row| GpuEngineReading {
                instance_name: row.instance,
                utilization_percent: row.value,
            })
            .collect();

        Ok(engines)
    } // End of fn read_engines.

    /// The per-process memory rows, dedicated and shared joined by instance name.
    fn read_memory(&self) -> Result<Vec<GpuMemoryReading>, OsError> {
        let dedicated: Vec<CounterValue<i64>> = self
            .query
            .read_integers(self.dedicated)
            .map_err(gpu_error)?;
        let shared: HashMap<String, u64> = self
            .query
            .read_integers(self.shared)
            .map_err(gpu_error)?
            .into_iter()
            .map(|row| (row.instance, non_negative(row.value)))
            .collect();

        Ok(join_memory(dedicated, &shared))
    } // End of fn read_memory.
} // End of impl GpuSampler.

/// Joins dedicated rows with the shared value of the same instance (0 when absent).
fn join_memory(
    dedicated: Vec<CounterValue<i64>>,
    shared: &HashMap<String, u64>,
) -> Vec<GpuMemoryReading> {
    dedicated
        .into_iter()
        .map(|row| {
            let shared_bytes: u64 = shared.get(&row.instance).copied().unwrap_or(0);

            GpuMemoryReading {
                instance_name: row.instance,
                dedicated_bytes: non_negative(row.value),
                shared_bytes,
            }
        })
        .collect()
} // End of fn join_memory.

/// A byte counter as unsigned (PDH reports them as signed 64-bit values).
fn non_negative(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
} // End of fn non_negative.

/// Maps a PDH failure while reading GPU counters.
fn gpu_error(error: PdhError) -> OsError {
    error.to_os_error(OsOperation::ReadGpuCounters)
} // End of fn gpu_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_rows_are_joined_by_instance_name() {
        let dedicated = vec![
            CounterValue {
                instance: "pid_1_luid_0x0_0x1_phys_0".to_owned(),
                value: 100,
            },
            CounterValue {
                instance: "pid_2_luid_0x0_0x1_phys_0".to_owned(),
                value: -5,
            },
        ];
        let shared: HashMap<String, u64> =
            HashMap::from([("pid_1_luid_0x0_0x1_phys_0".to_owned(), 7)]);
        let joined = join_memory(dedicated, &shared);

        assert_eq!(joined[0].dedicated_bytes, 100);
        assert_eq!(joined[0].shared_bytes, 7);
        assert_eq!(joined[1].dedicated_bytes, 0);
        assert_eq!(joined[1].shared_bytes, 0);
    } // End of fn memory_rows_are_joined_by_instance_name.
} // End of mod tests.
