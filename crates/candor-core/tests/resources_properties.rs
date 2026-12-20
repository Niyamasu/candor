//! Property tests of the resources engine: grouping partitions the processes, group sums equal
//! process sums, reconciliation lines sum exactly to the total, Theil-Sen invariants, the
//! growth flag, ring buffer bounds and the GPU instance-name parser.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::PathBuf;

use candor_core::resources::gpu_instance::{parse_engine_instance, parse_memory_instance};
use candor_core::resources::grouping::group_processes;
use candor_core::resources::reconcile::{
    COMPRESSION_PROCESS_NAME, LineKind, ReconcileError, reconcile,
};
use candor_core::resources::sampler::RingBuffer;
use candor_core::resources::trend::{TrendConfig, TrendPoint, assess, theil_sen_slope};
use candor_os::{
    FileTime, MemoryCounters, ProcessAccess, ProcessInfo, ProcessKey, ProcessSample, ServiceInfo,
    SystemTotals,
};
use proptest::prelude::*;

const MIB: f64 = 1024.0 * 1024.0;

/// One generated process: parent index, start time, image choice, package choice, memory.
type ProcessSeed = (u32, u64, u8, u8, Option<(u64, Option<u64>, u64)>);

fn sample_from_seed(pid: u32, seed: &ProcessSeed) -> ProcessSample {
    let (parent, start, image, package, memory) = *seed;
    let image_path: Option<PathBuf> = match image % 4 {
        0 => None,
        choice => Some(PathBuf::from(format!(r"C:\Apps\app{choice}.exe"))),
    };
    let package_id: Option<String> = match package % 4 {
        1 => Some("Pkg.A!App".to_owned()),
        2 => Some("Pkg.B!App".to_owned()),
        _ => None,
    };
    let memory: Option<MemoryCounters> = memory.map(
        |(working_set, private_working_set, private_commit)| MemoryCounters {
            working_set,
            private_working_set,
            private_commit,
            ..MemoryCounters::default()
        },
    );

    ProcessSample {
        info: ProcessInfo {
            key: ProcessKey {
                pid,
                start_time: FileTime(start),
            },
            parent_pid: Some(parent),
            image_name: format!("app{}.exe", image % 4),
            image_path,
            package_id,
            session_id: Some(1),
            access: ProcessAccess::Limited,
        },
        memory,
        cpu: None,
        io: None,
        issue: None,
    }
}

fn process_seed() -> impl Strategy<Value = ProcessSeed> {
    (
        0_u32..40,
        0_u64..20,
        any::<u8>(),
        any::<u8>(),
        prop::option::of((
            0_u64..1_000_000_000,
            prop::option::of(0_u64..1_000_000_000),
            0_u64..1_000_000_000,
        )),
    )
}

fn services_for(pids: &[u32]) -> Vec<ServiceInfo> {
    pids.iter()
        .enumerate()
        .map(|(index, pid)| ServiceInfo {
            name: format!("svc{index}"),
            display_name: format!("Service {index}"),
            pid: *pid,
            shared_process: index % 2 == 0,
        })
        .collect()
}

/// Builds reconciliation input: pid = index (so pid 0, the idle pseudo-process, appears),
/// some processes renamed to the compression process, and some listed twice with the key of
/// an earlier sample.
fn reconcile_samples(
    seeds: &[ProcessSeed],
    compression_mask: &[bool],
    duplicate_of: &[Option<usize>],
) -> Vec<ProcessSample> {
    let mut samples: Vec<ProcessSample> = Vec::with_capacity(seeds.len());
    let choices = compression_mask.iter().zip(duplicate_of);

    for ((index, seed), (is_compression, duplicate)) in seeds.iter().enumerate().zip(choices) {
        let pid: u32 = u32::try_from(index).unwrap_or(u32::MAX);
        let mut sample = sample_from_seed(pid, seed);
        let earlier_key: Option<ProcessKey> = duplicate
            .filter(|earlier| *earlier < index)
            .and_then(|earlier| samples.get(earlier))
            .map(|earlier| earlier.info.key);

        if *is_compression {
            sample.info.image_name = COMPRESSION_PROCESS_NAME.to_owned();
        }
        if let Some(key) = earlier_key {
            sample.info.key = key;
        }
        samples.push(sample);
    }

    samples
}

/// The reconciliation lines computed independently of the engine.
struct ReconcileOracle {
    private: u64,
    compressed: Option<u64>,
    attributed: u64,
}

impl ReconcileOracle {
    fn of(totals: &SystemTotals, samples: &[ProcessSample]) -> Self {
        let mut seen: HashSet<ProcessKey> = HashSet::new();
        let counted: Vec<&ProcessSample> = samples
            .iter()
            .filter(|sample| seen.insert(sample.info.key) && sample.info.key.pid != 0)
            .collect();
        let is_compression =
            |sample: &&&ProcessSample| sample.info.image_name == COMPRESSION_PROCESS_NAME;
        let private: u64 = counted
            .iter()
            .filter(|sample| !is_compression(sample))
            .filter_map(|sample| sample.memory.and_then(|memory| memory.private_working_set))
            .sum();
        let compression_sizes: Vec<u64> = counted
            .iter()
            .filter(is_compression)
            .filter_map(|sample| sample.memory.map(|memory| memory.working_set))
            .collect();
        let compressed: Option<u64> =
            (!compression_sizes.is_empty()).then(|| compression_sizes.iter().sum());
        let attributed: u64 = totals.physical_available
            + totals.modified_list.unwrap_or(0)
            + private
            + compressed.unwrap_or(0)
            + totals.kernel_paged_resident.unwrap_or(totals.kernel_paged)
            + totals.kernel_nonpaged;

        Self {
            private,
            compressed,
            attributed,
        }
    }
}

fn line_series(intercept: f64, slope: f64, count: usize) -> Vec<TrendPoint> {
    (0..count)
        .map(|index| {
            let seconds = index as f64 * 2.0;

            TrendPoint {
                seconds,
                bytes: intercept + slope * seconds,
            }
        })
        .collect()
}

proptest! {
    #[test]
    fn each_process_is_in_exactly_one_group_and_sums_match(
        seeds in prop::collection::vec(process_seed(), 0..40),
        service_pids in prop::collection::vec(0_u32..45, 0..8),
    ) {
        let samples: Vec<ProcessSample> = seeds
            .iter()
            .enumerate()
            .map(|(index, seed)| sample_from_seed(u32::try_from(index).unwrap(), seed))
            .collect();
        let grouping = group_processes(&samples, &services_for(&service_pids));

        let mut seen: HashSet<ProcessKey> = HashSet::new();
        for group in grouping.groups() {
            prop_assert!(!group.members.is_empty());
            prop_assert_eq!(group.totals.processes, group.members.len());
            for key in &group.members {
                prop_assert!(seen.insert(*key), "{:?} is in two groups", key);
                prop_assert_eq!(grouping.group_of(key), Some(group));
            }
        }
        prop_assert_eq!(seen.len(), samples.len());

        let process_private: u64 = samples
            .iter()
            .filter_map(|sample| sample.memory.and_then(|memory| memory.private_working_set))
            .sum();
        let process_commit: u64 = samples
            .iter()
            .filter_map(|sample| sample.memory.map(|memory| memory.private_commit))
            .sum();
        let group_private: u64 = grouping.groups().iter().map(|group| group.totals.private_working_set).sum();
        let group_commit: u64 = grouping.groups().iter().map(|group| group.totals.private_commit).sum();
        prop_assert_eq!(group_private, process_private);
        prop_assert_eq!(group_commit, process_commit);
    }

    #[test]
    fn reconciliation_lines_match_an_independent_oracle(
        physical_total in 0_u64..(1 << 40),
        available in 0_u64..(1 << 38),
        modified in prop::option::of(0_u64..(1 << 34)),
        pools in (0_u64..(1 << 32), 0_u64..(1 << 32)),
        seeds in prop::collection::vec(process_seed(), 0..30),
        compression_mask in prop::collection::vec(any::<bool>(), 30),
        duplicate_of in prop::collection::vec(prop::option::of(0_usize..30), 30),
    ) {
        let totals = SystemTotals {
            physical_total,
            physical_available: available,
            kernel_paged: pools.0,
            kernel_nonpaged: pools.1,
            modified_list: modified,
            ..SystemTotals::default()
        };
        let samples = reconcile_samples(&seeds, &compression_mask, &duplicate_of);
        let oracle = ReconcileOracle::of(&totals, &samples);

        match reconcile(&totals, &samples) {
            Ok(result) => {
                prop_assert!(oracle.attributed <= physical_total);
                prop_assert_eq!(result.lines_sum(), Some(physical_total));
                prop_assert_eq!(result.lines.last().map(|line| line.kind), Some(LineKind::NotAttributed));
                prop_assert_eq!(result.line(LineKind::Available), Some(available));
                prop_assert_eq!(result.line(LineKind::ModifiedList), modified);
                prop_assert_eq!(result.line(LineKind::KernelPools), Some(pools.0 + pools.1));
                prop_assert_eq!(result.line(LineKind::ProcessPrivate), Some(oracle.private));
                prop_assert_eq!(result.line(LineKind::CompressedStore), oracle.compressed);
                prop_assert_eq!(
                    result.line(LineKind::NotAttributed),
                    Some(physical_total - oracle.attributed)
                );
            }
            Err(ReconcileError::OverAttributed { total, attributed }) => {
                prop_assert_eq!(total, physical_total);
                prop_assert_eq!(attributed, oracle.attributed);
                prop_assert!(attributed > total);
            }
            Err(other) => prop_assert!(false, "unexpected error {other:?}"),
        }
    }

    #[test]
    fn slope_sign_follows_a_monotonic_series(
        steps in prop::collection::vec(1_u32..1_000_000, 2..60),
        rising in any::<bool>(),
    ) {
        let mut bytes: f64 = 1e9;
        let points: Vec<TrendPoint> = steps
            .iter()
            .enumerate()
            .map(|(index, step)| {
                let delta = f64::from(*step);
                bytes = if rising { bytes + delta } else { bytes - delta };

                TrendPoint { seconds: index as f64, bytes }
            })
            .collect();

        let slope: f64 = theil_sen_slope(&points).unwrap().unwrap();

        prop_assert!(if rising { slope > 0.0 } else { slope < 0.0 }, "slope {slope}");
    }

    #[test]
    fn slope_ignores_a_single_outlier_and_a_constant_offset(
        slope in -1e6_f64..1e6,
        intercept in 0.0_f64..1e10,
        count in 5_usize..80,
        outlier_index in any::<prop::sample::Index>(),
        outlier in -1e12_f64..1e12,
        offset in -1e9_f64..1e9,
    ) {
        let clean = line_series(intercept, slope, count);
        let mut noisy = clean.clone();
        noisy[outlier_index.index(count)].bytes = outlier;
        let shifted: Vec<TrendPoint> = clean
            .iter()
            .map(|point| TrendPoint { seconds: point.seconds, bytes: point.bytes + offset })
            .collect();

        let tolerance: f64 = 1e-6 * (1.0 + slope.abs()) + 1e-3;
        let clean_slope = theil_sen_slope(&clean).unwrap().unwrap();
        let noisy_slope = theil_sen_slope(&noisy).unwrap().unwrap();
        let shifted_slope = theil_sen_slope(&shifted).unwrap().unwrap();

        prop_assert!((clean_slope - slope).abs() <= tolerance);
        prop_assert!((noisy_slope - slope).abs() <= tolerance, "{noisy_slope} vs {slope}");
        prop_assert!((shifted_slope - slope).abs() <= tolerance);
    }

    #[test]
    fn steady_grower_is_flagged_and_sawtooth_is_not(
        rate_mib_per_second in 0.5_f64..50.0,
        count in 20_usize..120,
        tooth in 3_usize..10,
        amplitude_mib in 10.0_f64..500.0,
        jitter in prop::collection::vec(-0.25_f64..0.25, 120),
    ) {
        let config = TrendConfig::default();
        let grower: Vec<TrendPoint> = line_series(100.0 * MIB, rate_mib_per_second * MIB, count)
            .into_iter()
            .zip(&jitter)
            .map(|(point, noise)| TrendPoint {
                seconds: point.seconds,
                bytes: point.bytes + noise * rate_mib_per_second * MIB,
            })
            .collect();
        let sawtooth: Vec<TrendPoint> = (0..count)
            .map(|index| TrendPoint {
                seconds: index as f64 * 2.0,
                bytes: 100.0 * MIB + (index % tooth) as f64 * amplitude_mib * MIB,
            })
            .collect();

        prop_assert!(assess(&grower, &config).unwrap().keeps_growing());
        prop_assert!(!assess(&sawtooth, &config).unwrap().keeps_growing());
    }

    #[test]
    fn ring_buffer_never_exceeds_capacity(capacity in 1_usize..64, pushes in 0_usize..300) {
        let mut ring = RingBuffer::new(capacity);
        for value in 0..pushes {
            ring.push(value);
            prop_assert!(ring.len() <= capacity);
        }

        prop_assert_eq!(ring.len(), pushes.min(capacity));
        prop_assert_eq!(ring.latest().copied(), pushes.checked_sub(1));
    }

    #[test]
    fn gpu_parser_never_panics_and_round_trips(
        text in ".{0,300}",
        pid in any::<u32>(),
        high in any::<u32>(),
        low in any::<u32>(),
        phys in 0_u32..16,
        engine in 0_u32..64,
        engine_type in "[A-Za-z0-9 _-]{1,64}",
    ) {
        // Arbitrary text must be rejected or parsed, never panic; the result itself is unused.
        let _ignored = parse_engine_instance(&text);
        let _ignored = parse_memory_instance(&text);
        let adapter = format!("pid_{pid}_luid_0x{high:08X}_0x{low:08x}_phys_{phys}");
        let name = format!("{adapter}_eng_{engine}_engtype_{engine_type}");

        let parsed = parse_engine_instance(&name).unwrap();
        let memory = parse_memory_instance(&adapter).unwrap();

        prop_assert_eq!(parsed.adapter, memory);
        prop_assert_eq!(parsed.adapter.pid, pid);
        prop_assert_eq!((parsed.adapter.luid.high, parsed.adapter.luid.low), (high, low));
        prop_assert_eq!(parsed.engine, engine);
        prop_assert_eq!(parsed.engine_type, engine_type.as_str());
    }
}
