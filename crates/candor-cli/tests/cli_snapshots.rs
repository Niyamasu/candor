//! Snapshot tests of the CLI's text output, JSON output and Limitation messages, run against
//! the `candor-testkit` fakes: nothing here touches the real system.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers fail the test on any unexpected error"
)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use candor_cli::args::{DuplicateSearch, OutputFormat, ResourcesArgs, ScanArgs};
use candor_cli::commands::{
    ResourceSources, RunContext, SampleClock, ScanSources, run_resources, run_scan,
    write_resources, write_scan,
};
use candor_cli::i18n::Localizer;
use candor_cli::resources_report::ResourcesReport;
use candor_cli::scan_report::{RunState, ScanReport, render_limitations};
use candor_cli::scan_text::{TextOut, write_limitations};
use candor_os::{
    CancelToken, Cancelled, Capability, CapabilityStatus, CpuTimes, FileTime, IoCounters,
    Limitation, LimitationSeverity, MemoryCounters, Message, NullProgress, OsErrorKind,
    ProcessAccess, ProcessInfo, ProcessKey, ServiceInfo, SystemTotals, VolumeInfo,
};
use candor_testkit::fakes::capabilities::FakeCapabilities;
use candor_testkit::fakes::content::FakeContent;
use candor_testkit::fakes::probe::FakeProbe;
use candor_testkit::fakes::resources::{FakeResources, ProcessSpec};
use candor_testkit::fakes::volume::{FakeVolume, file_entry};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
/// FILETIME ticks per day.
const TICKS_PER_DAY: u64 = 864_000_000_000;
/// 2026-12-19 00:00 UTC as a FILETIME.
const NOW: FileTime = FileTime(134_421_120_000_000_000);
/// The fake process id of Candor itself.
const OWN_PID: u32 = 4242;

fn root() -> PathBuf {
    PathBuf::from("X:\\data")
} // End of fn root.

/// A file last written `days` before [`NOW`].
fn aged_file(name: &str, size: u64, days: u64) -> candor_os::EntryMetadata {
    let mut entry = file_entry(name, size);
    let written = FileTime(NOW.0 - days * TICKS_PER_DAY);

    entry.times.last_write = Some(written);
    entry
} // End of fn aged_file.

/// A small tree with every kind of finding: large and old files, duplicates, an empty folder,
/// a broken and an unparseable shortcut, and an unreadable folder.
fn fake_tree() -> (FakeVolume, FakeContent) {
    let root = root();
    let mut volume = FakeVolume::new(&root);
    let mut content = FakeContent::new();
    let shortcut: Vec<u8> =
        candor_testkit::windows_fixtures::shortcut_bytes(Path::new("X:\\gone\\report.docx"));
    let shortcut_size = u64::try_from(shortcut.len()).unwrap();

    volume
        .add_entry(
            root.join("video\\holiday.mp4"),
            aged_file("holiday.mp4", 3 * GIB, 10),
        )
        .add_entry(
            root.join("video\\clip.mp4"),
            aged_file("clip.mp4", 700 * MIB, 10),
        )
        .add_entry(
            root.join("archive\\2019.zip"),
            aged_file("2019.zip", 900 * MIB, 2000),
        )
        .add_entry(
            root.join("archive\\notes.txt"),
            aged_file("notes.txt", 4 * KIB, 400),
        )
        .add_entry(root.join("docs\\a.bin"), aged_file("a.bin", 16, 10))
        .add_entry(root.join("docs\\copy\\a.bin"), aged_file("a.bin", 16, 10))
        .add_entry(root.join("docs\\readme"), aged_file("readme", 100, 10))
        .add_dir(root.join("empty\\nested"))
        .add_entry(
            root.join("links\\broken.lnk"),
            aged_file("broken.lnk", shortcut_size, 10),
        )
        .add_entry(root.join("links\\bad.lnk"), aged_file("bad.lnk", 8, 10))
        .add_dir(root.join("locked"))
        .fail_folder(root.join("locked"), OsErrorKind::AccessDenied)
        .add_volume(volume_info());
    content
        .add(root.join("docs\\a.bin"), vec![7u8; 16])
        .add(root.join("docs\\copy\\a.bin"), vec![7u8; 16])
        .add(root.join("links\\broken.lnk"), shortcut)
        .add(root.join("links\\bad.lnk"), b"not lnk!".to_vec());

    (volume, content)
} // End of fn fake_tree.

fn volume_info() -> VolumeInfo {
    VolumeInfo {
        id: "\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\".to_owned(),
        mount_points: vec![PathBuf::from("X:\\")],
        label: Some("Data".to_owned()),
        file_system: "NTFS".to_owned(),
        serial: None,
        total_bytes: 500 * GIB,
        free_bytes: 120 * GIB,
        available_bytes: 120 * GIB,
        cluster_size: Some(4096),
        media: candor_os::MediaKind::Fixed,
        is_system: false,
    }
} // End of fn volume_info.

fn all_analyses() -> ScanArgs {
    ScanArgs {
        target: root(),
        format: OutputFormat::Text,
        top: 5,
        old_days: Some(365),
        duplicates: Some(DuplicateSearch { min_size: 8 }),
        empty_folders: true,
        broken_shortcuts: true,
        fast: false,
        report_only: None,
    }
} // End of fn all_analyses.

fn scan_with(args: &ScanArgs, cancel: &CancelToken) -> ScanReport {
    let localizer = Localizer::en_us().unwrap();
    let (volume, content) = fake_tree();
    let probe = FakeProbe::new();
    let capabilities = FakeCapabilities::new();
    let sources = ScanSources {
        volume: &volume,
        capabilities: &capabilities,
        content: &content,
        probe: &probe,
    };
    let context = RunContext {
        localizer: &localizer,
        cancel,
        progress: &NullProgress,
    };

    run_scan(sources, args, NOW, context).unwrap()
} // End of fn scan_with.

fn written(write: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut out: Vec<u8> = Vec::new();

    write(&mut out);
    String::from_utf8(out).unwrap()
} // End of fn written.

#[test]
fn scan_text_reads_from_the_largest_down() {
    let localizer = Localizer::en_us().unwrap();
    let report = scan_with(&all_analyses(), &CancelToken::new());

    let text = written(|out| write_scan(&report, OutputFormat::Text, &localizer, out).unwrap());

    insta::assert_snapshot!("scan_text", text);
} // End of fn scan_text_reads_from_the_largest_down.

#[test]
fn scan_json_has_a_schema_version() {
    let localizer = Localizer::en_us().unwrap();
    let report = scan_with(&all_analyses(), &CancelToken::new());

    let json = written(|out| write_scan(&report, OutputFormat::Json, &localizer, out).unwrap());

    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["kind"], "scan");
    insta::assert_snapshot!("scan_json", json);
} // End of fn scan_json_has_a_schema_version.

#[test]
fn scan_counts_the_findings() {
    let report = scan_with(&all_analyses(), &CancelToken::new());

    assert_eq!(report.status, RunState::Completed);
    assert_eq!(
        report.largest_files.first().unwrap().path,
        "X:\\data\\video\\holiday.mp4"
    );
    assert_eq!(report.duplicates.as_ref().unwrap().groups_found, 1);
    assert_eq!(report.shortcuts.as_ref().unwrap().broken, 1);
    assert_eq!(report.old_files.as_ref().unwrap().count, 2);
    assert_eq!(report.unreadable.total, 1);
    assert!(report.totals.incomplete);
} // End of fn scan_counts_the_findings.

#[test]
fn cancelled_scan_is_marked_partial() {
    let localizer = Localizer::en_us().unwrap();
    let cancel = CancelToken::new();
    let args = ScanArgs {
        old_days: None,
        duplicates: None,
        empty_folders: false,
        broken_shortcuts: false,
        fast: false,
        ..all_analyses()
    };

    cancel.cancel();
    let report = scan_with(&args, &cancel);
    let text = written(|out| write_scan(&report, OutputFormat::Text, &localizer, out).unwrap());

    assert_eq!(report.status, RunState::Cancelled);
    insta::assert_snapshot!("scan_cancelled_text", text);
} // End of fn cancelled_scan_is_marked_partial.

#[test]
fn limitation_messages_say_what_why_and_how() {
    let localizer = Localizer::en_us().unwrap();
    let limitations: Vec<Limitation> = vec![
        candor_core::limitation::tree_capacity(1_000_000),
        candor_core::limitation::needs_elevation(Message::new("cli-limitation-drives-what")),
        Limitation::new(
            Message::new("cli-limitation-self-cost-what"),
            Message::new("cli-limitation-self-cost-why"),
            LimitationSeverity::Partial,
        ),
        Limitation::new(
            Message::new("os-resources-private-ws-what"),
            Message::new("os-resources-private-ws-why"),
            LimitationSeverity::Info,
        )
        .with_how_to_enable(Message::new("os-resources-private-ws-how")),
    ];
    let rows = render_limitations(&localizer, &limitations).unwrap();
    let mut out = TextOut::default();

    write_limitations(&mut out, &rows, &localizer).unwrap();

    insta::assert_snapshot!("limitations_text", out.into_text());
    insta::assert_snapshot!(
        "limitations_json",
        serde_json::to_string_pretty(&rows).unwrap()
    );
} // End of fn limitation_messages_say_what_why_and_how.

/// A clock that advances by the interval at each wait, without sleeping; it can refuse a
/// wait as if Ctrl+C had been pressed.
struct StepClock {
    now: Duration,
    waits_before_cancel: Option<u32>,
} // End of struct StepClock.

impl SampleClock for StepClock {
    fn elapsed(&self) -> Duration {
        self.now
    } // End of fn elapsed.

    fn wait(&mut self, interval: Duration, cancel: &CancelToken) -> Result<(), Cancelled> {
        if self.waits_before_cancel == Some(0) {
            cancel.cancel();
        } // End of if cancel now.

        self.waits_before_cancel = self.waits_before_cancel.map(|left| left.saturating_sub(1));
        cancel.check()?;
        self.now += interval;
        Ok(())
    } // End of fn wait.
} // End of impl SampleClock for StepClock.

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
        logical_processors: 4,
    }
} // End of fn totals.

/// One process at frame `frame` (0-based): memory grows by 1 MiB and CPU by 500 ms per frame.
fn process(pid: u32, parent: Option<u32>, image: &str, private: u64, frame: u64) -> ProcessSpec {
    let grown: u64 = private + frame * MIB;
    let cpu_millis: u64 = 1_000 + frame * 500;

    ProcessSpec {
        info: ProcessInfo {
            key: ProcessKey {
                pid,
                start_time: FileTime(1_000 + u64::from(pid)),
            },
            parent_pid: parent,
            image_name: image.to_owned(),
            image_path: Some(PathBuf::from(format!("C:\\Program Files\\{image}"))),
            package_id: None,
            session_id: Some(1),
            access: ProcessAccess::Limited,
        },
        memory: Some(MemoryCounters {
            working_set: grown + 20 * MIB,
            private_working_set: Some(grown),
            private_commit: grown + 10 * MIB,
            peak_working_set: grown + 30 * MIB,
            paged_pool: 100 * KIB,
            nonpaged_pool: 10 * KIB,
        }),
        cpu: Some(CpuTimes {
            kernel: Duration::from_millis(cpu_millis / 2),
            user: Duration::from_millis(cpu_millis / 2),
        }),
        io: Some(IoCounters::default()),
        issue: None,
    }
} // End of fn process.

/// A protected process that cannot be opened.
fn denied(pid: u32) -> ProcessSpec {
    let mut spec = process(pid, None, "protected.exe", 0, 0);

    spec.info.access = ProcessAccess::Denied;
    spec.memory = None;
    spec.cpu = None;
    spec.io = None;
    spec.issue = Some(OsErrorKind::AccessDenied);
    spec
} // End of fn denied.

fn fake_resources() -> FakeResources {
    let mut probe = FakeResources::new(totals());

    for frame in 0..3 {
        probe.push_frame(vec![
            process(4, None, "Memory Compression", 400 * MIB, 0),
            process(100, None, "chrome.exe", 300 * MIB, frame),
            process(101, Some(100), "chrome.exe", 200 * MIB, frame),
            process(200, None, "svchost.exe", 50 * MIB, 0),
            process(OWN_PID, None, "candor.exe", 8 * MIB, 0),
            denied(300),
        ]);
    } // End of for frame.

    probe.set_services(vec![ServiceInfo {
        name: "Dnscache".to_owned(),
        display_name: "DNS Client".to_owned(),
        pid: 200,
        shared_process: true,
    }]);
    probe
} // End of fn fake_resources.

fn sample(args: &ResourcesArgs, waits_before_cancel: Option<u32>) -> Vec<ResourcesReport> {
    let localizer = Localizer::en_us().unwrap();
    let probe = fake_resources();
    let mut capabilities = FakeCapabilities::new();
    let cancel = CancelToken::new();
    let mut clock = StepClock {
        now: Duration::ZERO,
        waits_before_cancel,
    };
    let mut reports: Vec<ResourcesReport> = Vec::new();

    capabilities.set(
        Capability::PrivateWorkingSet,
        CapabilityStatus::Partial(
            Limitation::new(
                Message::new("os-resources-private-ws-what"),
                Message::new("os-resources-private-ws-why"),
                LimitationSeverity::Info,
            )
            .with_how_to_enable(Message::new("os-resources-private-ws-how")),
        ),
    );
    let sources = ResourceSources {
        probe: &probe,
        capabilities: &capabilities,
        own_pid: OWN_PID,
    };
    let context = RunContext {
        localizer: &localizer,
        cancel: &cancel,
        progress: &NullProgress,
    };
    let mut emit = |report: &ResourcesReport| {
        reports.push(report.clone());
        Ok(())
    };

    run_resources(sources, args, context, &mut clock, &mut emit).unwrap();
    reports
} // End of fn sample.

fn three_samples(format: OutputFormat) -> ResourcesArgs {
    ResourcesArgs {
        format,
        watch: None,
        samples: Some(3),
        self_cost: true,
    }
} // End of fn three_samples.

#[test]
fn resources_text_explains_memory() {
    let localizer = Localizer::en_us().unwrap();
    let args = three_samples(OutputFormat::Text);
    let reports = sample(&args, None);

    let text = written(|out| write_resources(&reports[0], &args, &localizer, out).unwrap());

    assert_eq!(reports.len(), 1, "only the last of 3 samples is reported");
    assert!(reports[0].memory.lines_sum_to_total);
    insta::assert_snapshot!("resources_text", text);
} // End of fn resources_text_explains_memory.

#[test]
fn resources_json_has_a_schema_version() {
    let localizer = Localizer::en_us().unwrap();
    let args = three_samples(OutputFormat::Json);
    let reports = sample(&args, None);

    let json = written(|out| write_resources(&reports[0], &args, &localizer, out).unwrap());

    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["self_cost"]["pid"], OWN_PID);
    insta::assert_snapshot!("resources_json", json);
} // End of fn resources_json_has_a_schema_version.

#[test]
fn watching_reports_every_sample_as_one_json_line() {
    let localizer = Localizer::en_us().unwrap();
    let args = ResourcesArgs {
        format: OutputFormat::Json,
        watch: Some(Duration::from_secs(1)),
        samples: Some(3),
        self_cost: false,
    };
    let reports = sample(&args, None);

    let lines = written(|out| {
        for report in &reports {
            write_resources(report, &args, &localizer, out).unwrap();
        }
    });

    assert_eq!(reports.len(), 3);
    assert_eq!(lines.lines().count(), 3);
    assert!(reports[2].applications[0].cpu_percent.is_some());
} // End of fn watching_reports_every_sample_as_one_json_line.

#[test]
fn ctrl_c_while_sampling_reports_the_latest_sample() {
    let reports = sample(&three_samples(OutputFormat::Text), Some(1));

    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].sample, 2);
    assert!(reports[0].cancelled);
} // End of fn ctrl_c_while_sampling_reports_the_latest_sample.
