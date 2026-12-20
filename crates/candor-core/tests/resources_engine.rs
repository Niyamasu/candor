//! Resources engine against `FakeResources`: reconciliation, grouping, sampler, trend, GPU
//! summary and the explanation ids. No real process is read.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::Duration;

use candor_core::CoreError;
use candor_core::resources::explain::{self, ids};
use candor_core::resources::gpu_instance::summarize;
use candor_core::resources::grouping::{GroupReason, group_processes};
use candor_core::resources::reconcile::{
    COMPRESSION_PROCESS_NAME, LineKind, ReconcileError, ReconcileGap, reconcile,
};
use candor_core::resources::sampler::{Sampler, SamplerConfig};
use candor_core::resources::trend::{TrendConfig, TrendVerdict};
use candor_os::{
    CancelToken, CpuTimes, FileTime, GpuEngineReading, GpuReadings, MemoryCounters, OsErrorKind,
    ProcessAccess, ProcessInfo, ProcessKey, ProcessSample, ResourceProbe, ServiceInfo,
    SystemTotals,
};
use candor_testkit::fakes::resources::{FakeResources, ProcessSpec, ResourceCall};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn info(pid: u32, start: u64, parent: Option<u32>, image: &str) -> ProcessInfo {
    ProcessInfo {
        key: ProcessKey {
            pid,
            start_time: FileTime(start),
        },
        parent_pid: parent,
        image_name: image.to_owned(),
        image_path: Some(PathBuf::from(format!(r"C:\Apps\{image}"))),
        package_id: None,
        session_id: Some(1),
        access: ProcessAccess::Limited,
    }
}

fn memory(private_ws: u64, commit: u64) -> MemoryCounters {
    MemoryCounters {
        working_set: private_ws * 2,
        private_working_set: Some(private_ws),
        private_commit: commit,
        ..MemoryCounters::default()
    }
}

fn spec(info: ProcessInfo, private_ws: u64, commit: u64) -> ProcessSpec {
    ProcessSpec {
        info,
        memory: Some(memory(private_ws, commit)),
        cpu: None,
        io: None,
        issue: None,
    }
}

fn totals() -> SystemTotals {
    SystemTotals {
        physical_total: 16 * GIB,
        physical_available: 6 * GIB,
        commit_total: 12 * GIB,
        commit_limit: 24 * GIB,
        system_cache: 5 * GIB,
        kernel_paged: 512 * MIB,
        kernel_nonpaged: 256 * MIB,
        kernel_paged_resident: Some(512 * MIB),
        modified_list: Some(300 * MIB),
        standby_list: Some(5 * GIB),
        free_zero_list: Some(GIB),
        page_size: 4096,
        logical_processors: 8,
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper: the fake has no injected failure here"
)]
fn read_processes(fake: &FakeResources) -> Vec<ProcessSample> {
    fake.processes(&CancelToken::new()).unwrap()
}

#[test]
fn reconciliation_lines_sum_exactly_to_the_total() {
    let mut fake = FakeResources::new(totals());
    fake.push_frame(vec![
        spec(info(4, 1, None, "System"), 0, 0),
        spec(info(100, 2, Some(4), COMPRESSION_PROCESS_NAME), 0, 0),
        spec(info(200, 3, None, "app.exe"), GIB, 2 * GIB),
        spec(info(300, 4, None, "tool.exe"), 512 * MIB, GIB),
    ]);
    let samples = read_processes(&fake);

    let result = reconcile(&fake.system_totals().unwrap(), &samples).unwrap();

    // The compression process's working set is the store: 2 x 0 here.
    assert_eq!(result.line(LineKind::CompressedStore), Some(0));
    assert_eq!(result.line(LineKind::ProcessPrivate), Some(GIB + 512 * MIB));
    assert_eq!(result.line(LineKind::KernelPools), Some(768 * MIB));
    assert_eq!(result.lines_sum(), Some(16 * GIB));
    assert_eq!(result.lines.last().unwrap().kind, LineKind::NotAttributed);
    assert_eq!(
        result.line(LineKind::NotAttributed),
        Some(16 * GIB - 6 * GIB - 300 * MIB - GIB - 512 * MIB - 768 * MIB)
    );
    assert!(result.gaps.is_empty(), "{:?}", result.gaps);
    assert!(result.available_split.is_some());
}

#[test]
fn compressed_store_uses_the_compression_working_set() {
    let compression = ProcessSpec {
        memory: Some(MemoryCounters {
            working_set: 700 * MIB,
            ..MemoryCounters::default()
        }),
        ..spec(info(100, 2, None, "memory compression"), 0, 0)
    };
    let samples: Vec<ProcessSample> = {
        let mut fake = FakeResources::new(totals());
        fake.push_frame(vec![compression]);
        read_processes(&fake)
    };

    let result = reconcile(&totals(), &samples).unwrap();

    assert_eq!(result.line(LineKind::CompressedStore), Some(700 * MIB));
    assert_eq!(result.line(LineKind::ProcessPrivate), Some(0));
}

#[test]
fn unreadable_counters_become_gaps_not_guesses() {
    let mut no_lists = totals();
    no_lists.modified_list = None;
    no_lists.standby_list = None;
    let denied = ProcessSpec {
        memory: None,
        issue: Some(OsErrorKind::AccessDenied),
        ..spec(info(8, 1, None, "protected.exe"), 0, 0)
    };
    let mut fake = FakeResources::new(no_lists);
    fake.push_frame(vec![denied]);

    let result = reconcile(&no_lists, &read_processes(&fake)).unwrap();

    assert_eq!(result.line(LineKind::ModifiedList), None);
    assert_eq!(result.available_split, None);
    assert_eq!(result.lines_sum(), Some(no_lists.physical_total));
    assert_eq!(
        result.gaps,
        vec![
            ReconcileGap::ModifiedListUnreadable,
            ReconcileGap::PrivateWorkingSetMissing { processes: 1 },
            ReconcileGap::CompressedStoreNotFound,
        ]
    );
}

#[test]
fn negative_remainder_is_an_error_not_clamped() {
    let mut fake = FakeResources::new(totals());
    fake.push_frame(vec![spec(info(9, 1, None, "huge.exe"), 20 * GIB, 0)]);

    let error = reconcile(&totals(), &read_processes(&fake)).unwrap_err();

    assert!(matches!(
        error,
        ReconcileError::OverAttributed { total, .. } if total == 16 * GIB
    ));
}

#[test]
fn grouping_follows_the_plan_rules() {
    let mut packaged_a = info(30, 5, None, "Calc.exe");
    packaged_a.package_id = Some("Microsoft.Calc!App".to_owned());
    let mut packaged_b = info(31, 6, Some(99), "CalcHelper.exe");
    packaged_b.package_id = Some("Microsoft.Calc!App".to_owned());
    let mut no_path = info(60, 20, Some(50), "browser.exe");
    no_path.image_path = None;
    let frame = vec![
        spec(info(10, 1, None, "svchost.exe"), 10 * MIB, 10 * MIB),
        spec(packaged_a, MIB, MIB),
        spec(packaged_b, MIB, MIB),
        // Browser tree: root 50, child 51, grandchild 52 (same image path).
        spec(info(50, 10, Some(1), "browser.exe"), 100 * MIB, 100 * MIB),
        spec(info(51, 11, Some(50), "browser.exe"), 50 * MIB, 50 * MIB),
        spec(info(52, 12, Some(51), "browser.exe"), 25 * MIB, 25 * MIB),
        // PID reuse: the listed process 50 started after this child, so no link.
        spec(info(53, 9, Some(50), "browser.exe"), MIB, MIB),
        // Orphan: its parent is not listed.
        spec(info(70, 30, Some(12345), "orphan.exe"), MIB, MIB),
        // A cycle by ids: each names the other; start times allow at most one link.
        spec(info(80, 40, Some(81), "loop.exe"), MIB, MIB),
        spec(info(81, 41, Some(80), "loop.exe"), MIB, MIB),
        // Same parent but a different program: its own group.
        spec(info(90, 50, Some(50), "helper.exe"), MIB, MIB),
        // No image path: cannot prove the same program.
        spec(no_path, MIB, MIB),
    ];
    let services = vec![
        ServiceInfo {
            name: "Dnscache".to_owned(),
            display_name: "DNS Client".to_owned(),
            pid: 10,
            shared_process: true,
        },
        ServiceInfo {
            name: "Appinfo".to_owned(),
            display_name: "Application Information".to_owned(),
            pid: 10,
            shared_process: true,
        },
        ServiceInfo {
            name: "Stopped".to_owned(),
            display_name: "Stopped service".to_owned(),
            pid: 0,
            shared_process: false,
        },
    ];
    let mut fake = FakeResources::new(totals());
    fake.push_frame(frame).set_services(services);
    let samples = read_processes(&fake);

    let grouping = group_processes(&samples, &fake.services().unwrap());
    let group_of = |pid: u32, start: u64| {
        grouping
            .group_of(&ProcessKey {
                pid,
                start_time: FileTime(start),
            })
            .unwrap()
    };

    assert_eq!(
        group_of(10, 1).reason,
        GroupReason::Services {
            names: vec!["Appinfo".to_owned(), "Dnscache".to_owned()],
            shared_host: true,
        }
    );
    assert!(explain::shared_host_note(group_of(10, 1)).is_some());
    assert_eq!(group_of(30, 5).members.len(), 2);
    assert_eq!(group_of(30, 5).label, "Microsoft.Calc!App");
    let browser = group_of(52, 12);
    assert_eq!(browser.members.len(), 3);
    assert_eq!(
        browser.reason,
        GroupReason::ParentTree {
            root: ProcessKey {
                pid: 50,
                start_time: FileTime(10),
            },
        }
    );
    assert_eq!(browser.totals.private_working_set, 175 * MIB);
    assert_eq!(group_of(53, 9).reason, GroupReason::SingleProcess);
    assert_eq!(group_of(70, 30).reason, GroupReason::SingleProcess);
    assert_eq!(group_of(81, 41).members.len(), 2);
    assert_eq!(group_of(90, 50).members.len(), 1);
    assert_eq!(group_of(60, 20).members.len(), 1);
    let member_count: usize = grouping
        .groups()
        .iter()
        .map(|group| group.members.len())
        .sum();
    assert_eq!(member_count, samples.len());
}

#[test]
fn duplicate_keys_are_grouped_once() {
    let mut fake = FakeResources::new(totals());
    fake.push_frame(vec![
        spec(info(5, 1, None, "a.exe"), MIB, MIB),
        spec(info(5, 1, None, "a.exe"), MIB, MIB),
    ]);

    let grouping = group_processes(&read_processes(&fake), &[]);

    assert_eq!(grouping.groups().len(), 1);
    assert_eq!(grouping.groups()[0].members.len(), 1);
}

fn grower_frame(step: u64, pid_start: u64) -> Vec<ProcessSpec> {
    let mut grower = spec(
        info(1, pid_start, None, "grower.exe"),
        0,
        100 * MIB + step * 4 * MIB,
    );
    grower.cpu = Some(CpuTimes {
        kernel: Duration::ZERO,
        user: Duration::from_millis(step * 500),
    });
    let sawtooth = spec(
        info(2, 1, None, "gc.exe"),
        0,
        100 * MIB + (step % 5) * 40 * MIB,
    );

    vec![grower, sawtooth]
}

#[test]
fn sampler_flags_the_grower_and_not_the_sawtooth() {
    let config = SamplerConfig::new(Duration::from_secs(1), Duration::from_secs(30), 16).unwrap();
    let mut fake = FakeResources::new(totals());
    for step in 0..30 {
        fake.push_frame(grower_frame(step, 1));
    }
    let mut sampler = Sampler::new(config);
    let cancel = CancelToken::new();

    for step in 0..30_u64 {
        sampler
            .sample_once(&fake, &cancel, Duration::from_secs(step))
            .unwrap();
    }

    let trend = TrendConfig::default();
    let grower_key = ProcessKey {
        pid: 1,
        start_time: FileTime(1),
    };
    let gc_key = ProcessKey {
        pid: 2,
        start_time: FileTime(1),
    };
    let grower = sampler.history(&grower_key).unwrap();
    let gc = sampler.history(&gc_key).unwrap();
    let grower_trend = grower.assess_growth(&trend).unwrap();

    assert_eq!(grower.points().len(), 30);
    assert_eq!(grower_trend.verdict, TrendVerdict::KeepsGrowing);
    assert_eq!(
        explain::trend_message(&grower_trend, trend.min_samples()).id(),
        ids::TREND_KEEPS_GROWING
    );
    assert!(!gc.assess_growth(&trend).unwrap().keeps_growing());
    // 0.5 s of CPU per 1 s on 8 processors.
    let cpu: f64 = grower.cpu_percent(8).unwrap();
    assert!((cpu - 6.25).abs() < 1e-9, "{cpu}");
    assert_eq!(sampler.system().len(), 30);
}

#[test]
fn sampler_keeps_rings_bounded_and_separates_reused_pids() {
    let config = SamplerConfig::new(Duration::from_secs(1), Duration::from_secs(4), 2).unwrap();
    let mut fake = FakeResources::new(totals());
    for step in 0..6 {
        fake.push_frame(grower_frame(step, 1));
    }
    // PID 1 is reused by a new process; a third process exceeds the cap of 2.
    let mut reused = grower_frame(6, 500);
    reused.push(spec(info(3, 1, None, "extra.exe"), 0, 0));
    fake.push_frame(reused);
    let mut sampler = Sampler::new(config);
    let cancel = CancelToken::new();

    for step in 0..7_u64 {
        sampler
            .sample_once(&fake, &cancel, Duration::from_secs(step))
            .unwrap();
    }

    let old_key = ProcessKey {
        pid: 1,
        start_time: FileTime(1),
    };
    let new_key = ProcessKey {
        pid: 1,
        start_time: FileTime(500),
    };

    assert_eq!(sampler.history(&old_key).unwrap().points().len(), 4);
    assert_eq!(sampler.untracked_processes(), 2);
    assert!(sampler.history(&new_key).is_none());

    // After one window without the old PID-1 process, it is dropped and the new one fits.
    for step in 7..13_u64 {
        sampler
            .sample_once(&fake, &cancel, Duration::from_secs(step))
            .unwrap();
    }

    assert!(sampler.history(&old_key).is_none());
    let new_history = sampler.history(&new_key).unwrap();
    assert!(new_history.points().len() <= 4);
    assert_eq!(new_history.cpu_percent(8), Some(0.0));
}

#[test]
fn sampler_run_stops_on_break_cancel_and_probe_failure() {
    let config =
        SamplerConfig::new(Duration::from_millis(10), Duration::from_millis(100), 8).unwrap();
    let mut fake = FakeResources::new(totals());
    fake.push_frame(grower_frame(0, 1));
    let mut sampler = Sampler::new(config);
    let mut ticks: u32 = 0;

    sampler
        .run(&fake, &CancelToken::new(), |_sampler, samples| {
            ticks += 1;
            assert_eq!(samples.len(), 2);
            if ticks == 3 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
    assert_eq!(ticks, 3);
    assert_eq!(sampler.system().len(), 3);

    let cancel = CancelToken::new();
    let result = sampler.run(&fake, &cancel, |_sampler, _samples| {
        cancel.cancel();
        ControlFlow::Continue(())
    });
    assert!(matches!(result, Err(CoreError::Cancelled)));

    fake.fail(ResourceCall::Processes, OsErrorKind::AccessDenied);
    let failed = sampler.run(&fake, &CancelToken::new(), |_sampler, _samples| {
        ControlFlow::Continue(())
    });
    assert!(
        matches!(failed, Err(CoreError::Os(error)) if error.kind() == OsErrorKind::AccessDenied)
    );
}

#[test]
fn gpu_rows_from_the_probe_are_summarized() {
    let mut fake = FakeResources::new(totals());
    fake.set_gpu(GpuReadings {
        engines: vec![
            GpuEngineReading {
                instance_name: "pid_10168_luid_0x00000000_0x0000D1A5_phys_0_eng_0_engtype_3D"
                    .to_owned(),
                utilization_percent: 12.5,
            },
            GpuEngineReading {
                instance_name: "not a gpu row".to_owned(),
                utilization_percent: 1.0,
            },
        ],
        memory: Vec::new(),
    });

    let summary = summarize(&fake.gpu().unwrap());

    assert_eq!(summary.per_process[&10168].busiest_engine_percent, 12.5);
    assert_eq!(
        explain::gpu_note(&summary).unwrap().id(),
        ids::GPU_UNPARSED_ROWS
    );
}

#[test]
fn every_explanation_id_exists_in_the_resources_ftl() {
    let ftl: &str = include_str!("../../../i18n/en-US/resources.ftl");
    let defined: Vec<&str> = ftl
        .lines()
        .filter_map(|line| line.split_once(" ="))
        .map(|(id, _)| id.trim())
        .collect();
    let used = [
        ids::LINE_AVAILABLE,
        ids::LINE_AVAILABLE_EXPLAIN,
        ids::LINE_MODIFIED,
        ids::LINE_MODIFIED_EXPLAIN,
        ids::LINE_PROCESS_PRIVATE,
        ids::LINE_PROCESS_PRIVATE_EXPLAIN,
        ids::LINE_COMPRESSED,
        ids::LINE_COMPRESSED_EXPLAIN,
        ids::LINE_KERNEL_POOLS,
        ids::LINE_KERNEL_POOLS_EXPLAIN,
        ids::LINE_NOT_ATTRIBUTED,
        ids::LINE_NOT_ATTRIBUTED_EXPLAIN,
        ids::WHY_SUM_DIFFERS,
        ids::COMMIT_VS_PHYSICAL,
        ids::AVAILABLE_SPLIT,
        ids::GAP_MODIFIED_UNREADABLE,
        ids::GAP_PRIVATE_MISSING,
        ids::GAP_COMPRESSED_NOT_FOUND,
        ids::GAP_COMPRESSED_UNREADABLE,
        ids::GAP_PAGED_RESIDENT_UNREADABLE,
        ids::RECONCILE_OVERFLOW,
        ids::RECONCILE_OVER_ATTRIBUTED,
        ids::GROUP_SERVICES,
        ids::GROUP_SHARED_HOST,
        ids::GROUP_PACKAGE,
        ids::GROUP_TREE,
        ids::GROUP_SINGLE,
        ids::TREND_KEEPS_GROWING,
        ids::TREND_NOT_ENOUGH_SAMPLES,
        ids::TREND_NO_STEADY_GROWTH,
        ids::TREND_BELOW_MINIMUM,
        ids::GPU_UNPARSED_ROWS,
        ids::IO_ALL_KINDS,
    ];

    for id in used {
        assert!(defined.contains(&id), "{id} is missing from resources.ftl");
    }

    let notes = explain::reconciliation_notes(&reconcile(&totals(), &[]).unwrap());
    for note in notes {
        assert!(defined.contains(&note.id()), "{} is missing", note.id());
    }
}
