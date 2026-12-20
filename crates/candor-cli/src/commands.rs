//! Runs `candor scan` and `candor resources` over any `candor-os` implementation.
//!
//! The binary passes the Windows implementations; tests pass the `candor-testkit` fakes and a
//! fake [`SampleClock`], so the whole command runs without touching the real system.

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use candor_core::CoreError;
use candor_core::resources::sampler::{Sampler, SamplerConfig};
use candor_core::storage::RunControl;
use candor_core::storage::analyses::broken_shortcuts::{ShortcutSources, check_shortcuts};
use candor_core::storage::analyses::duplicates::{DuplicateOptions, find_duplicates};
use candor_core::storage::analyses::empty_folders::empty_folders;
use candor_core::storage::analyses::old::{AgeCriteria, old_files};
use candor_core::storage::mft::{FastScanChoice, FastScanOutcome, fast_scan};
use candor_core::storage::scan::{ScanOptions, ScanOutcome, scan};
use candor_os::ElevatedSessions;
use candor_os::{
    CancelToken, Cancelled, Capability, CapabilityQuery, ContentReader, FileTime, Limitation,
    LimitationSeverity, Message, OsError, PathProbe, ProcessSample, ProgressEvent, ProgressSink,
    ProgressStage, ResourceProbe, ServiceInfo, VolumeSource,
};

use crate::args::{OutputFormat, ResourcesArgs, ScanArgs};
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::resources_report::{
    ResourcesReport, ResourcesSnapshot, SamplePosition, build_resources_report,
};
use crate::resources_text::render_resources;
use crate::scan_report::{DuplicateRun, OldFilesRun, ScanReport, ScanResults, build_scan_report};
use crate::scan_text::render_scan;

/// Samples taken by `candor resources` without `--watch` or `--samples` (two, so CPU use is
/// known).
pub const DEFAULT_SAMPLES: u32 = 2;
/// How often a wait checks for Ctrl+C.
const CANCEL_POLL: Duration = Duration::from_millis(50);
/// The capabilities a scan relies on.
const SCAN_CAPABILITIES: [Capability; 3] = [
    Capability::DirectoryEnumeration,
    Capability::FileKeys,
    Capability::AllocatedSizes,
];
/// The capabilities `candor resources` relies on.
const RESOURCE_CAPABILITIES: [Capability; 6] = [
    Capability::ProcessMemory,
    Capability::PrivateWorkingSet,
    Capability::ProcessCpu,
    Capability::MemoryLists,
    Capability::ServiceMap,
    Capability::PackageIdentity,
];

/// The OS services a scan reads through.
#[derive(Clone, Copy)]
pub struct ScanSources<'a> {
    /// Directory listings and metadata.
    pub volume: &'a dyn VolumeSource,
    /// What the volume source can do here.
    pub capabilities: &'a dyn CapabilityQuery,
    /// File content (duplicates and shortcuts only).
    pub content: &'a dyn ContentReader,
    /// Attribute-only path checks (shortcut targets only).
    pub probe: &'a dyn PathProbe,
} // End of struct ScanSources.

/// Text, cancellation and progress for one command.
#[derive(Clone, Copy)]
pub struct RunContext<'a> {
    /// Renders every message.
    pub localizer: &'a Localizer,
    /// Fired by Ctrl+C.
    pub cancel: &'a CancelToken,
    /// Receives progress events.
    pub progress: &'a dyn ProgressSink,
} // End of struct RunContext.

/// Scans `args.target` (already absolute) and runs the analyses it asks for.
///
/// `now` is the reference time for old files. On Ctrl+C the scan stops early and the report
/// says the result is partial.
///
/// # Errors
///
/// [`CliError::Core`] for invalid options or a failed worker; [`CliError::I18n`] when a message
/// cannot be rendered. Unreadable paths are issues in the report, not errors.
pub fn run_scan(
    sources: ScanSources<'_>,
    args: &ScanArgs,
    now: FileTime,
    context: RunContext<'_>,
) -> Result<ScanReport, CliError> {
    let control = RunControl::new(context.cancel, context.progress);
    let roots: Vec<PathBuf> = vec![args.target.clone()];
    let outcome: ScanOutcome = scan(sources.volume, &roots, &ScanOptions::default(), control)?;

    analyze(outcome, sources, args, now, context)
} // End of fn run_scan.

/// The fast scan (A10): the tree comes from the volume's MFT through the elevated helper,
/// which the caller may start only with `choice` (the user accepted the notice); every
/// analysis then runs as for a walk, and the result carries the "snapshot" limitation.
///
/// # Errors
///
/// As [`run_scan`], plus [`CliError::Core`] when the helper cannot start or read the MFT.
pub fn run_fast_scan(
    sources: ScanSources<'_>,
    sessions: &dyn ElevatedSessions,
    choice: &FastScanChoice,
    args: &ScanArgs,
    now: FileTime,
    context: RunContext<'_>,
) -> Result<ScanReport, CliError> {
    let control = RunControl::new(context.cancel, context.progress);
    let fast: FastScanOutcome = fast_scan(sessions, choice, args.target.as_os_str(), control)?;

    analyze(fast.scan, sources, args, now, context)
} // End of fn run_fast_scan.

/// Runs the analyses `args` asks for over a finished tree and builds the report.
fn analyze(
    outcome: ScanOutcome,
    sources: ScanSources<'_>,
    args: &ScanArgs,
    now: FileTime,
    context: RunContext<'_>,
) -> Result<ScanReport, CliError> {
    let control = RunControl::new(context.cancel, context.progress);
    let results = ScanResults {
        target: args.target.clone(),
        volumes: sources.volume.volumes(),
        old_files: args.old_days.map(|days| old_files_run(&outcome, now, days)),
        duplicates: duplicate_run(&outcome, sources, args, control)?,
        empty_folders: args.empty_folders.then(|| empty_folders(&outcome.tree)),
        shortcuts: shortcut_run(&outcome, sources, args, control)?,
        capability_limitations: capability_limitations(
            sources.capabilities,
            &scan_capabilities(args),
        ),
        outcome,
    };

    build_scan_report(&results, args.top, context.localizer)
} // End of fn analyze.

/// A3: the files last written at least `days` days before `now`.
fn old_files_run(outcome: &ScanOutcome, now: FileTime, days: u64) -> OldFilesRun {
    let criteria = AgeCriteria::days(now, days);

    OldFilesRun {
        min_age_days: days,
        report: old_files(&outcome.tree, &criteria),
    }
} // End of fn old_files_run.

/// A4, when `--duplicates` was given.
fn duplicate_run(
    outcome: &ScanOutcome,
    sources: ScanSources<'_>,
    args: &ScanArgs,
    control: RunControl<'_>,
) -> Result<Option<DuplicateRun>, CliError> {
    let Some(search) = args.duplicates else {
        return Ok(None);
    }; // End of let-else search.
    let options = DuplicateOptions {
        min_size: search.min_size,
        ..DuplicateOptions::default()
    };
    let report = find_duplicates(&outcome.tree, sources.content, &options, control)?;

    Ok(Some(DuplicateRun {
        min_size: search.min_size,
        report,
    }))
} // End of fn duplicate_run.

/// A6, when `--broken-shortcuts` was given.
fn shortcut_run(
    outcome: &ScanOutcome,
    sources: ScanSources<'_>,
    args: &ScanArgs,
    control: RunControl<'_>,
) -> Result<Option<candor_core::storage::analyses::broken_shortcuts::ShortcutReport>, CliError> {
    let wants_shortcuts: bool = args.broken_shortcuts;

    if wants_shortcuts {
        let readers = ShortcutSources {
            reader: sources.content,
            probe: sources.probe,
        };

        Ok(Some(check_shortcuts(&outcome.tree, readers, control)?))
    } else {
        Ok(None)
    } // End of if wants_shortcuts.
} // End of fn shortcut_run.

/// The capabilities this scan uses: listing always, content and probes when asked for.
fn scan_capabilities(args: &ScanArgs) -> Vec<Capability> {
    let mut capabilities: Vec<Capability> = SCAN_CAPABILITIES.to_vec();
    let reads_content = args.duplicates.is_some() || args.broken_shortcuts;

    if reads_content {
        capabilities.push(Capability::ContentRead);
    } // End of if reads_content.

    if args.broken_shortcuts {
        capabilities.push(Capability::PathProbe);
    } // End of if broken_shortcuts.

    capabilities
} // End of fn scan_capabilities.

/// The limitations of every capability that is partial or unavailable here.
fn capability_limitations(
    query: &dyn CapabilityQuery,
    capabilities: &[Capability],
) -> Vec<Limitation> {
    capabilities
        .iter()
        .filter_map(|capability| query.capability(*capability).limitation().cloned())
        .collect()
} // End of fn capability_limitations.

/// Writes a scan report to `out` as text or JSON.
///
/// # Errors
///
/// [`CliError::Output`], [`CliError::Json`] or [`CliError::I18n`].
pub fn write_scan(
    report: &ScanReport,
    format: OutputFormat,
    localizer: &Localizer,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    match format {
        OutputFormat::Text => out.write_all(render_scan(report, localizer)?.as_bytes())?,
        OutputFormat::Json => write_pretty_json(report, out)?,
    } // End of match format.

    out.flush()?;
    Ok(())
} // End of fn write_scan.

/// Writes pretty JSON and a final newline.
fn write_pretty_json<T: serde::Serialize>(value: &T, out: &mut dyn Write) -> Result<(), CliError> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)?;
    Ok(())
} // End of fn write_pretty_json.

/// The time source of the resource sampler: real in the binary, scripted in tests.
pub trait SampleClock {
    /// Time since sampling started.
    fn elapsed(&self) -> Duration;

    /// Waits until the next sample is due.
    ///
    /// # Errors
    ///
    /// [`Cancelled`] when Ctrl+C fired while waiting.
    fn wait(&mut self, interval: Duration, cancel: &CancelToken) -> Result<(), Cancelled>;
} // End of trait SampleClock.

/// The wall clock; ticks stay on interval boundaries (a late tick is not made up).
#[derive(Debug, Clone, Copy)]
pub struct RealClock {
    start: Instant,
} // End of struct RealClock.

impl RealClock {
    /// Starts the clock now.
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
        }
    } // End of fn start.

    /// The next interval boundary after now.
    fn next_boundary(&self, interval: Duration) -> Instant {
        let interval_nanos: u128 = interval.as_nanos().max(1);
        let ticks_done: u128 = self.start.elapsed().as_nanos() / interval_nanos;
        let next_nanos: u64 = u64::try_from((ticks_done + 1) * interval_nanos).unwrap_or(u64::MAX);

        self.start + Duration::from_nanos(next_nanos)
    } // End of fn next_boundary.
} // End of impl RealClock.

impl SampleClock for RealClock {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    } // End of fn elapsed.

    fn wait(&mut self, interval: Duration, cancel: &CancelToken) -> Result<(), Cancelled> {
        let due: Instant = self.next_boundary(interval);

        loop {
            cancel.check()?;

            let remaining: Duration = due.saturating_duration_since(Instant::now());
            let is_due = remaining.is_zero();

            if is_due {
                break Ok(());
            } // End of if is_due.

            std::thread::sleep(remaining.min(CANCEL_POLL));
        } // End of loop.
    } // End of fn wait.
} // End of impl SampleClock for RealClock.

/// The OS services `candor resources` reads through.
#[derive(Clone, Copy)]
pub struct ResourceSources<'a> {
    /// System totals, processes and services.
    pub probe: &'a dyn ResourceProbe,
    /// What the probe can do here.
    pub capabilities: &'a dyn CapabilityQuery,
    /// The process id of Candor itself in the probe's process list (read with
    /// `--self-cost`).
    pub own_pid: u32,
} // End of struct ResourceSources.

/// How a sampling run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplingEnd {
    /// Samples taken.
    pub samples: u32,
    /// True when Ctrl+C stopped it.
    pub cancelled: bool,
} // End of struct SamplingEnd.

/// The sampling plan derived from the arguments.
#[derive(Debug, Clone, Copy)]
struct SamplingPlan {
    /// Time between two samples.
    interval: Duration,
    /// Samples to take; `None` until Ctrl+C.
    planned: Option<u32>,
    /// True when every sample gets a report (`--watch`).
    report_each: bool,
} // End of struct SamplingPlan.

/// Samples resources as `args` asks and passes each report to `emit`.
///
/// Without `--watch`, only the last sample is reported (or the latest one when Ctrl+C stops
/// the run). With `--watch`, every sample is reported until `--samples` or Ctrl+C.
///
/// # Errors
///
/// [`CliError::Core`] for an invalid interval or a failed probe call; any error `emit`
/// returns.
pub fn run_resources(
    sources: ResourceSources<'_>,
    args: &ResourcesArgs,
    context: RunContext<'_>,
    clock: &mut dyn SampleClock,
    emit: &mut dyn FnMut(&ResourcesReport) -> Result<(), CliError>,
) -> Result<SamplingEnd, CliError> {
    let plan: SamplingPlan = sampling_plan(args);
    let config = SamplerConfig::new(
        plan.interval,
        window_for(plan.interval),
        SamplerConfig::DEFAULT_MAX_PROCESSES,
    )?;
    let mut limitations: Vec<Limitation> =
        capability_limitations(sources.capabilities, &RESOURCE_CAPABILITIES);
    let services: Vec<ServiceInfo> = read_services(sources.probe, &mut limitations);
    let mut state = SamplingState {
        sampler: Sampler::new(config),
        latest: Vec::new(),
        taken: 0,
        reported_latest: false,
        cancelled: false,
    };
    let fixed = FixedInputs {
        services: &services,
        limitations: &limitations,
        self_pid: args.self_cost.then_some(sources.own_pid),
        localizer: context.localizer,
        plan,
    };

    loop {
        let sampled: bool =
            take_sample(&mut state, sources.probe, context.cancel, clock.elapsed())?;

        if !sampled {
            break;
        } // End of if not sampled.

        report_sampling(context.progress, state.taken, plan.planned);

        let is_last = plan.planned == Some(state.taken);
        let should_report = plan.report_each || is_last;

        state.reported_latest = should_report;

        if should_report {
            emit(&fixed.report(&state)?)?;
        } // End of if should_report.

        if is_last {
            break;
        } // End of if is_last.

        let was_cancelled = clock.wait(plan.interval, context.cancel).is_err();

        if was_cancelled {
            state.cancelled = true;
            break;
        } // End of if was_cancelled.
    } // End of loop.

    let owes_report = state.cancelled && state.taken > 0 && !state.reported_latest;

    if owes_report {
        emit(&fixed.report(&state)?)?;
    } // End of if owes_report.

    Ok(SamplingEnd {
        samples: state.taken,
        cancelled: state.cancelled,
    })
} // End of fn run_resources.

/// What changes from one sample to the next.
struct SamplingState {
    /// The ring buffers.
    sampler: Sampler,
    /// The latest process samples.
    latest: Vec<ProcessSample>,
    /// Samples taken.
    taken: u32,
    /// True when the latest sample was reported.
    reported_latest: bool,
    /// True when Ctrl+C stopped the run.
    cancelled: bool,
} // End of struct SamplingState.

/// What stays the same for every report of a run.
struct FixedInputs<'a> {
    /// Services, read once.
    services: &'a [ServiceInfo],
    /// Limitations known before sampling.
    limitations: &'a [Limitation],
    /// Candor's process id, with `--self-cost`.
    self_pid: Option<u32>,
    /// Renders every message.
    localizer: &'a Localizer,
    /// The plan.
    plan: SamplingPlan,
} // End of struct FixedInputs.

impl FixedInputs<'_> {
    /// The report of the latest sample.
    fn report(&self, state: &SamplingState) -> Result<ResourcesReport, CliError> {
        let position = SamplePosition {
            sample: state.taken,
            planned: self.plan.planned,
            interval_millis: u64::try_from(self.plan.interval.as_millis()).unwrap_or(u64::MAX),
            cancelled: state.cancelled,
        };
        let snapshot = ResourcesSnapshot {
            sampler: &state.sampler,
            samples: &state.latest,
            services: self.services,
            position,
            self_pid: self.self_pid,
            limitations: self.limitations,
        };

        build_resources_report(&snapshot, self.localizer)
    } // End of fn report.
} // End of impl FixedInputs.

/// Takes one sample; `false` when Ctrl+C fired first.
fn take_sample(
    state: &mut SamplingState,
    probe: &dyn ResourceProbe,
    cancel: &CancelToken,
    at: Duration,
) -> Result<bool, CliError> {
    match state.sampler.sample_once(probe, cancel, at) {
        Ok(samples) => {
            state.latest = samples;
            state.taken = state.taken.saturating_add(1);
            Ok(true)
        }
        Err(CoreError::Cancelled) => {
            state.cancelled = true;
            Ok(false)
        }
        Err(error) => Err(error.into()),
    } // End of match sample_once.
} // End of fn take_sample.

/// Reports one sample taken to the progress sink.
fn report_sampling(progress: &dyn ProgressSink, taken: u32, planned: Option<u32>) {
    let event = ProgressEvent {
        stage: ProgressStage::Sampling,
        done: u64::from(taken),
        total: planned.map(u64::from),
        bytes: 0,
        current: None,
    };

    progress.report(event);
} // End of fn report_sampling.

/// The interval, the sample count and whether each sample is reported.
fn sampling_plan(args: &ResourcesArgs) -> SamplingPlan {
    match args.watch {
        Some(interval) => SamplingPlan {
            interval,
            planned: args.samples,
            report_each: true,
        },
        None => SamplingPlan {
            interval: SamplerConfig::DEFAULT_INTERVAL,
            planned: Some(args.samples.unwrap_or(DEFAULT_SAMPLES)),
            report_each: false,
        },
    } // End of match watch.
} // End of fn sampling_plan.

/// The history window: the default, or two intervals when that is longer.
fn window_for(interval: Duration) -> Duration {
    SamplerConfig::DEFAULT_WINDOW.max(interval.saturating_mul(2))
} // End of fn window_for.

/// Reads the services once; a failure becomes a limitation and an empty list.
fn read_services(probe: &dyn ResourceProbe, limitations: &mut Vec<Limitation>) -> Vec<ServiceInfo> {
    match probe.services() {
        Ok(services) => services,
        Err(error) => {
            limitations.push(services_limitation(&error));
            Vec::new()
        }
    } // End of match services.
} // End of fn read_services.

/// The limitation shown when the service list could not be read.
fn services_limitation(error: &OsError) -> Limitation {
    let why = Message::new("cli-limitation-services-why").with_arg("error", error.to_string());

    Limitation::new(
        Message::new("cli-limitation-services-what"),
        why,
        LimitationSeverity::Partial,
    )
} // End of fn services_limitation.

/// Writes one resources report: text, pretty JSON, or one JSON line per sample when watching.
///
/// # Errors
///
/// [`CliError::Output`], [`CliError::Json`] or [`CliError::I18n`].
pub fn write_resources(
    report: &ResourcesReport,
    args: &ResourcesArgs,
    localizer: &Localizer,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let is_watching = args.watch.is_some();

    match args.format {
        OutputFormat::Text => {
            out.write_all(render_resources(report, localizer)?.as_bytes())?;

            if is_watching {
                writeln!(out)?;
            } // End of if is_watching.
        }
        OutputFormat::Json if is_watching => {
            serde_json::to_writer(&mut *out, report)?;
            writeln!(out)?;
        }
        OutputFormat::Json => write_pretty_json(report, out)?,
    } // End of match format.

    out.flush()?;
    Ok(())
} // End of fn write_resources.
