//! The `candor` program: disk and memory analysis and careful cleaning for Windows.
//!
//! This file is the composition root: it builds the Windows implementations of the
//! `candor-os` traits and hands them to `candor_cli::commands` (scan, resources) and
//! `candor_cli::care` (clean, undo, quarantine, history, report, exclude, audit),
//! `candor_cli::system` (startup, software, disks) and `candor_cli::recover` (Phase 4), which
//! drive `candor-core`. It never asks for administrator rights (the embedded manifest says
//! `asInvoker`); only an explicit `--allow-admin` (clean run, startup boot history, the fast
//! scan, a raw volume recovery) starts the elevated helper, for that one operation, after
//! printing why.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use candor_cli::CliError;
use candor_cli::args::{self, Invocation};
use candor_cli::i18n::Localizer;
use candor_cli::text::render_value;
use candor_os::Message;

/// The only text printed without the message files: they failed to load, so nothing else can
/// be shown. Kept to ASCII and a fixed code so it reads the same in any console.
const LOCALIZER_FAILED: &str = "candor: E-I18N-LOAD: the message files could not be loaded.";

/// The exit code after Ctrl+C stopped a command (128 + SIGINT, the shell convention).
const EXIT_CANCELLED: u8 = 130;

fn main() -> ExitCode {
    let localizer: Localizer = match Localizer::en_us() {
        Ok(localizer) => localizer,
        Err(_) => {
            // No message file could be loaded, so no message can be translated: a fixed line
            // (not an error's English Display text) says what happened.
            eprintln!("{LOCALIZER_FAILED}");
            return ExitCode::FAILURE;
        }
    }; // End of match Localizer::en_us.
    let invocation: Invocation = match args::parse(&localizer, std::env::args_os()) {
        Ok(invocation) => invocation,
        // Prints help or version (exit 0) or the usage error (exit 2), as clap decides.
        Err(error) => error.exit(),
    }; // End of match parse.

    match platform::run(&localizer, invocation) {
        Ok(code) => code,
        Err(error) => {
            report_error(&localizer, &error);
            ExitCode::FAILURE
        }
    } // End of match run.
} // End of fn main.

/// Prints a command's failure to standard error, through its Fluent message (never the
/// English `Display` text).
fn report_error(localizer: &Localizer, error: &CliError) {
    let detail: String = render_value(localizer, error);
    let message = Message::new("cli-error").with_arg("detail", detail.clone());
    let text: String = localizer.format(&message).unwrap_or(detail);

    eprintln!("{text}");
} // End of fn report_error.

/// The Windows composition.
#[cfg(windows)]
mod platform {
    use std::io::{IsTerminal, Write};
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime};

    use candor_cli::CliError;
    use candor_cli::args::{Invocation, ReportOnly, ResourcesArgs, ScanArgs, resolve_target};
    use candor_cli::commands::{
        RealClock, ResourceSources, RunContext, ScanSources, run_fast_scan, run_resources,
        run_scan, write_resources, write_scan,
    };
    use candor_cli::data_dir::DataDir;
    use candor_cli::i18n::Localizer;
    use candor_cli::progress::{LineMode, print_progress};
    use candor_cli::resources_report::ResourcesReport;
    use candor_cli::scan_report::RunState;
    use candor_cli::scan_text::say;
    use candor_cli::scheduled_scan::{
        ReportOnlyRecord, ScanProfile, load_scan_profile, record_report_only,
    };
    use candor_cli::text::render_value;
    use candor_os::{CancelToken, ChannelProgress, FileTime, ProgressEvent, ProgressSink};
    use candor_os_windows::content::WindowsContentReader;
    use candor_os_windows::priority::BackgroundPriority;
    use candor_os_windows::probe::WindowsPathProbe;
    use candor_os_windows::resources::WindowsResourceProbe;
    use candor_os_windows::walker::WindowsVolumeSource;

    use candor_cli::text::{line, render};
    use candor_core::elevation::protocol::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
    use candor_core::storage::mft::{FastScanChoice, FastScanNotice};
    use candor_os::{VolumeIdentity, VolumeIdentityProbe};
    use candor_os_windows::elevation::WindowsElevation;
    use candor_os_windows::pipe::FrameLimits;
    use candor_os_windows::volume_identity::WindowsVolumeIdentity;

    use super::{EXIT_CANCELLED, care, recover, schedule, system};

    /// Progress events buffered between the core and the printer (extra ones are dropped).
    const PROGRESS_CAPACITY: usize = 16;
    /// The shortest time between two progress lines.
    const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

    /// Runs one command with the Windows implementations.
    pub fn run(localizer: &Localizer, invocation: Invocation) -> Result<ExitCode, CliError> {
        let cancel = CancelToken::new();

        install_ctrl_c(&cancel, localizer);

        match invocation {
            Invocation::Scan(scan) => scan_command(localizer, scan, &cancel),
            Invocation::Resources(resources) => resources_command(localizer, &resources, &cancel),
            Invocation::Care(command) => care::care_command(localizer, &command, &cancel),
            Invocation::System(command) => system::system_command(localizer, &command, &cancel),
            Invocation::Recover(command) => recover::recover_command(localizer, &command, &cancel),
            Invocation::Schedule(args) => schedule::schedule_command(localizer, &args),
            Invocation::Privacy(args) => care::privacy_command(localizer, &args, &cancel),
        } // End of match invocation.
    } // End of fn run.

    /// The first Ctrl+C cancels cleanly; a second one ends the program at once.
    fn install_ctrl_c(cancel: &CancelToken, localizer: &Localizer) {
        let token: CancelToken = cancel.clone();
        let notice: String = localizer.text("cli-cancelling");
        let pressed = AtomicBool::new(false);
        let installed = ctrlc::set_handler(move || {
            let is_second_press = pressed.swap(true, Ordering::SeqCst);

            if is_second_press {
                std::process::exit(i32::from(EXIT_CANCELLED));
            } // End of if is_second_press.

            eprintln!("\n{notice}");
            token.cancel();
        }); // End of closure ctrl_c.

        // The handler library's error has only English text, so the message names no detail.
        if installed.is_err() {
            eprintln!("{}", localizer.text("cli-ctrl-c-unavailable"));
        } // End of if installed failed.
    } // End of fn install_ctrl_c.

    /// `candor scan`.
    fn scan_command(
        localizer: &Localizer,
        mut args: ScanArgs,
        cancel: &CancelToken,
    ) -> Result<ExitCode, CliError> {
        let report_only: Option<(ReportOnly, DataDir)> = match args.report_only.take() {
            Some(options) => Some(apply_profile(&mut args, options)?),
            None => None,
        }; // End of match report_only.
        let started_at: FileTime = now();

        args.target = resolve_target(&args.target)?;

        let _priority: Option<BackgroundPriority> = lower_priority(localizer);
        let volume = WindowsVolumeSource::new();
        let content = WindowsContentReader::new();
        let probe = WindowsPathProbe::new();
        let sources = ScanSources {
            volume: &volume,
            capabilities: &volume,
            content: &content,
            probe: &probe,
        };
        let scan_time: FileTime = now();
        let fast: Option<(FastScanChoice, WindowsElevation)> = if args.fast {
            Some((fast_choice(localizer, &args.target)?, helper()?))
        } else {
            None
        }; // End of if fast.
        let report = with_progress(scan_line_mode(), |progress| {
            let context = RunContext {
                localizer,
                cancel,
                progress,
            };

            match &fast {
                Some((choice, elevation)) => {
                    run_fast_scan(sources, elevation, choice, &args, scan_time, context)
                }
                None => run_scan(sources, &args, scan_time, context),
            } // End of match fast.
        })?; // End of closure scan.

        match &report_only {
            Some((_, data)) => {
                let record: ReportOnlyRecord =
                    record_report_only(&report, data, localizer, started_at, now())?;
                let paths: Vec<String> = record
                    .report_paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect();
                let text: String = line(
                    localizer,
                    "cli-scan-recorded",
                    &[
                        ("id", record.history_id.to_string()),
                        ("paths", paths.join(", ")),
                    ],
                );

                println!("{text}");
            }
            None => write_scan(
                &report,
                args.format,
                localizer,
                &mut std::io::stdout().lock(),
            )?,
        } // End of match report_only.

        let was_cancelled = report.status == RunState::Cancelled;
        let code: ExitCode = if was_cancelled {
            ExitCode::from(EXIT_CANCELLED)
        } else {
            ExitCode::SUCCESS
        };

        Ok(code)
    } // End of fn scan_command.

    /// Fills the scan options from the scheduled scan's profile; returns the options and the
    /// data folder the result is recorded in.
    fn apply_profile(
        args: &mut ScanArgs,
        options: ReportOnly,
    ) -> Result<(ReportOnly, DataDir), CliError> {
        let data: DataDir = care::data_dir(options.data_dir.as_deref())?;
        let profile: ScanProfile = load_scan_profile(&data, &options.profile)?;

        args.target = profile.target;
        args.top = profile.top.unwrap_or(args.top);
        Ok((options, data))
    } // End of fn apply_profile.

    /// The current time (the epoch when the clock cannot be read).
    fn now() -> FileTime {
        FileTime::from_system_time(SystemTime::now()).unwrap_or(FileTime(0))
    } // End of fn now.

    /// The user's fast-scan choice: the target must be a drive root; the operation and the
    /// reason are printed before the helper (and its UAC prompt) starts.
    fn fast_choice(
        localizer: &Localizer,
        target: &std::path::Path,
    ) -> Result<FastScanChoice, CliError> {
        let is_root = target.parent().is_none();

        if !is_root {
            return Err(CliError::FastScanNeedsDriveRoot {
                path: target.to_path_buf(),
            });
        } // End of if not is_root.

        let identity: VolumeIdentity = WindowsVolumeIdentity::new().identify_path(target)?;
        let notice = FastScanNotice::new(identity.volume_guid_path);
        let text: String = line(
            localizer,
            "cli-fast-scan-notice",
            &[
                ("operation", render(localizer, notice.operation())),
                ("reason", render(localizer, notice.reason())),
            ],
        );

        eprintln!("{text}");
        Ok(notice.accept())
    } // End of fn fast_choice.

    /// The elevated helper next to this program (started only when a session opens).
    fn helper() -> Result<WindowsElevation, CliError> {
        let elevation = WindowsElevation::next_to_current_exe(FrameLimits {
            request_bytes: MAX_REQUEST_BYTES,
            response_bytes: MAX_RESPONSE_BYTES,
        })?;

        Ok(elevation)
    } // End of fn helper.

    /// Puts the process in background mode for the scan (plan A.3.6 allows the process scope
    /// on the command line); a refusal only costs speed, so it is a note, not an error.
    fn lower_priority(localizer: &Localizer) -> Option<BackgroundPriority> {
        match BackgroundPriority::enter_process() {
            Ok(guard) => Some(guard),
            Err(error) => {
                let detail: String = render_value(localizer, &error);
                let text: String = say(localizer, "cli-priority-not-lowered", &[("error", detail)])
                    .unwrap_or_else(|_| localizer.text("cli-priority-not-lowered"));

                eprintln!("{text}");
                None
            }
        } // End of match enter_process.
    } // End of fn lower_priority.

    /// `candor resources`.
    fn resources_command(
        localizer: &Localizer,
        args: &ResourcesArgs,
        cancel: &CancelToken,
    ) -> Result<ExitCode, CliError> {
        let probe = WindowsResourceProbe::new();
        let sources = ResourceSources {
            probe: &probe,
            capabilities: &probe,
            own_pid: std::process::id(),
        };
        let mut clock = RealClock::start();
        let mut stdout = std::io::stdout().lock();
        let mut emit = |report: &ResourcesReport| -> Result<(), CliError> {
            write_resources(report, args, localizer, &mut stdout)
        }; // End of closure emit.
        // Reports go to standard output while sampling, so progress uses whole lines.
        let end = with_progress(LineMode::Appended, |progress| {
            let context = RunContext {
                localizer,
                cancel,
                progress,
            };

            run_resources(sources, args, context, &mut clock, &mut emit)
        })?; // End of closure resources.
        // Watching ends with Ctrl+C by design; a planned run cut short is partial.
        let is_partial = end.cancelled && args.watch.is_none();
        let code: ExitCode = if is_partial {
            ExitCode::from(EXIT_CANCELLED)
        } else {
            ExitCode::SUCCESS
        };

        Ok(code)
    } // End of fn resources_command.

    /// Runs `work` with a progress sink whose events a printer thread writes to standard
    /// error in `mode`.
    fn with_progress<T>(mode: LineMode, work: impl FnOnce(&dyn ProgressSink) -> T) -> T {
        let (sink, events) = ChannelProgress::new(PROGRESS_CAPACITY, PROGRESS_INTERVAL);
        let printer = thread::spawn(move || print_progress_lines(&events, mode));
        let result: T = work(&sink);

        // Dropping the sink closes the channel, which ends the printer's loop.
        drop(sink);

        // The printer only writes progress lines; a panic there must not hide the result,
        // which goes to standard output.
        let _joined = printer.join();

        result
    } // End of fn with_progress.

    /// Rewrites one line in place on a terminal; one line per event otherwise.
    fn scan_line_mode() -> LineMode {
        let is_terminal: bool = std::io::stderr().is_terminal();

        if is_terminal {
            LineMode::InPlace
        } else {
            LineMode::Appended
        } // End of if is_terminal.
    } // End of fn scan_line_mode.

    /// The printer thread: its own localizer (the bundle is not `Sync`).
    fn print_progress_lines(events: &std::sync::mpsc::Receiver<ProgressEvent>, mode: LineMode) {
        let Ok(localizer) = Localizer::en_us() else {
            return;
        }; // End of let-else localizer.
        let mut err = std::io::stderr().lock();

        // Progress is best effort: when standard error cannot be written, there is nowhere
        // to report that, and the command's output on standard output is unaffected.
        let _printed = print_progress(events, &localizer, &mut err, mode);
        let _flushed = err.flush();
    } // End of fn print_progress_lines.
} // End of mod platform.

/// The Windows composition of the Phase 2 commands.
#[cfg(windows)]
mod care {
    use std::process::ExitCode;
    use std::time::SystemTime;

    use candor_cli::CliError;
    use candor_cli::care::{CareContext, CareSystem, Finish, run_care};
    use candor_cli::care_args::{CareCommand, CareCommon};
    use candor_cli::data_dir::DataDir;
    use candor_cli::i18n::Localizer;
    use candor_cli::privacy::{PrivacyArgs, run_privacy};
    use candor_cli::text::render_value;
    use candor_core::elevation::protocol::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
    use candor_core::logging::{DEFAULT_RETENTION_FILES, LoggingGuard, init_file_logging};
    use candor_os::cleaning::{KnownFolder, KnownFolders};
    use candor_os::{CancelToken, FileTime};
    use candor_os_windows::command_runner::WindowsCommandRunner;
    use candor_os_windows::content::WindowsContentReader;
    use candor_os_windows::elevation::WindowsElevation;
    use candor_os_windows::file_ops::WindowsFileOperations;
    use candor_os_windows::free_space::WindowsFreeSpace;
    use candor_os_windows::identity::WindowsFileIdentity;
    use candor_os_windows::in_use::WindowsInUse;
    use candor_os_windows::known_folders::WindowsKnownFolders;
    use candor_os_windows::pipe::FrameLimits;
    use candor_os_windows::privacy::WindowsBrowserPageLauncher;
    use candor_os_windows::recycle::WindowsRecycleBin;
    use candor_os_windows::resources::WindowsResourceProbe;
    use candor_os_windows::sync_root::WindowsSyncRoots;
    use candor_os_windows::walker::WindowsVolumeSource;

    use super::EXIT_CANCELLED;

    /// The exit code when a command finished with failed items or audit problems.
    const EXIT_PROBLEMS: u8 = 1;

    /// Runs one Phase 2 command with the Windows implementations.
    pub fn care_command(
        localizer: &Localizer,
        command: &CareCommand,
        cancel: &CancelToken,
    ) -> Result<ExitCode, CliError> {
        with_care(localizer, command.common(), cancel, |system, context| {
            run_care(command, system, context)
        })
    } // End of fn care_command.

    /// Runs one `privacy` command (Phase 5, G) with the Windows implementations; `open` uses
    /// the browser launcher, nothing else starts a program.
    pub fn privacy_command(
        localizer: &Localizer,
        args: &PrivacyArgs,
        cancel: &CancelToken,
    ) -> Result<ExitCode, CliError> {
        let launcher = WindowsBrowserPageLauncher::new();

        with_care(localizer, &args.common, cancel, |system, context| {
            run_privacy(args, system, &launcher, context)
        })
    } // End of fn privacy_command.

    /// The data folder: `--data-dir`, else `portable.marker` beside `candor.exe`, else
    /// `%LOCALAPPDATA%\Candor`.
    pub fn data_dir(explicit: Option<&std::path::Path>) -> Result<DataDir, CliError> {
        let folders = WindowsKnownFolders::new();
        let local_app_data = folders.path(KnownFolder::LocalAppData).ok();
        // Without the executable path the portable marker cannot be checked; the profile
        // folder is then used, as before Phase 5.
        let exe_path: Option<std::path::PathBuf> = std::env::current_exe().ok();

        DataDir::locate(explicit, exe_path.as_deref(), local_app_data)
    } // End of fn data_dir.

    /// Builds the Windows services and the context of a Phase 2-style command, runs `run`,
    /// and turns how it finished into the exit code.
    fn with_care(
        localizer: &Localizer,
        common: &CareCommon,
        cancel: &CancelToken,
        run: impl FnOnce(CareSystem<'_>, &mut CareContext<'_>) -> Result<Finish, CliError>,
    ) -> Result<ExitCode, CliError> {
        let folders = WindowsKnownFolders::new();
        let data: DataDir = data_dir(common.data_dir.as_deref())?;
        let _logging: Option<LoggingGuard> = start_logging(localizer, &data);
        let volume = WindowsVolumeSource::new();
        let sync_roots = WindowsSyncRoots::new();
        let in_use = WindowsInUse::new();
        let processes = WindowsResourceProbe::new();
        let identity = WindowsFileIdentity::new();
        let free_space = WindowsFreeSpace::new();
        let file_ops = WindowsFileOperations::new();
        let recycle_bin = WindowsRecycleBin::new();
        let content = WindowsContentReader::new();
        let runner = WindowsCommandRunner::new()?;
        let elevation = WindowsElevation::next_to_current_exe(FrameLimits {
            request_bytes: MAX_REQUEST_BYTES,
            response_bytes: MAX_RESPONSE_BYTES,
        })?;
        let system = CareSystem {
            volume: &volume,
            folders: &folders,
            sync_roots: &sync_roots,
            in_use: &in_use,
            processes: &processes,
            identity: &identity,
            free_space: &free_space,
            file_ops: &file_ops,
            recycle_bin: &recycle_bin,
            content: &content,
            runner: &runner,
            elevation: &elevation,
            // No build probe exists yet; rules with a `min_build` are then all kept.
            os_build: None,
            quarantine_volume: None,
        };
        let now = || FileTime::from_system_time(SystemTime::now()).unwrap_or(FileTime(0));
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let mut context = CareContext {
            localizer,
            data: &data,
            cancel,
            now: &now,
            out: &mut stdout,
            notices: &mut stderr,
        };
        let finish: Finish = run(system, &mut context)?;
        let code: ExitCode = match finish {
            Finish::Done => ExitCode::SUCCESS,
            Finish::Problems => ExitCode::from(EXIT_PROBLEMS),
            Finish::Cancelled => ExitCode::from(EXIT_CANCELLED),
        }; // End of match finish.

        Ok(code)
    } // End of fn with_care.

    /// Starts the daily JSON log in the data folder; a failure is a notice, not an error,
    /// because the audit log and history still record every change.
    fn start_logging(localizer: &Localizer, data: &DataDir) -> Option<LoggingGuard> {
        match init_file_logging(&data.logs(), DEFAULT_RETENTION_FILES) {
            Ok(guard) => Some(guard),
            Err(error) => {
                eprintln!("{}", render_value(localizer, &error));
                None
            }
        } // End of match init_file_logging.
    } // End of fn start_logging.
} // End of mod care.

/// The Windows composition of the Phase 3 commands (`startup`, `software`, `disks`).
#[cfg(windows)]
mod system {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::time::SystemTime;

    use candor_cli::CliError;
    use candor_cli::care::{CareContext, Finish};
    use candor_cli::data_dir::DataDir;
    use candor_cli::i18n::Localizer;
    use candor_cli::system::{SystemDeps, leftover_roots, run_system};
    use candor_cli::system_args::SystemCommand;
    use candor_core::elevation::protocol::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
    use candor_core::software::LeftoverRoot;
    use candor_os::{CancelToken, FileTime, MediaKind, VolumeInfo, VolumeSource, WideText};
    use candor_os_windows::command_runner::WindowsCommandRunner;
    use candor_os_windows::drives::WindowsDriveHealth;
    use candor_os_windows::elevation::WindowsElevation;
    use candor_os_windows::free_space::WindowsFreeSpace;
    use candor_os_windows::in_use::WindowsInUse;
    use candor_os_windows::known_folders::WindowsKnownFolders;
    use candor_os_windows::pipe::FrameLimits;
    use candor_os_windows::power::WindowsPowerSource;
    use candor_os_windows::resources::WindowsResourceProbe;
    use candor_os_windows::services_config::WindowsServiceStore;
    use candor_os_windows::signature::WindowsSignatureVerifier;
    use candor_os_windows::software::WindowsInstalledSoftware;
    use candor_os_windows::startup::WindowsStartupStore;
    use candor_os_windows::tasks::WindowsTaskStore;
    use candor_os_windows::walker::WindowsVolumeSource;

    use super::EXIT_CANCELLED;

    /// The exit code when a run finished with items not done.
    const EXIT_PROBLEMS: u8 = 1;

    /// Runs one Phase 3 command with the Windows implementations.
    pub fn system_command(
        localizer: &Localizer,
        command: &SystemCommand,
        cancel: &CancelToken,
    ) -> Result<ExitCode, CliError> {
        let folders = WindowsKnownFolders::new();
        let data: DataDir = super::care::data_dir(command.common().data_dir.as_deref())?;
        let volume = WindowsVolumeSource::new();
        let runner = WindowsCommandRunner::new()?;
        let elevation = WindowsElevation::next_to_current_exe(FrameLimits {
            request_bytes: MAX_REQUEST_BYTES,
            response_bytes: MAX_RESPONSE_BYTES,
        })?;
        let environment: Vec<(WideText, WideText)> = environment();
        let roots: Vec<LeftoverRoot> = leftover_roots(&folders);
        let measure_roots: Vec<PathBuf> = fixed_volume_roots(&volume);
        let deps = SystemDeps {
            startup: &WindowsStartupStore::new(),
            services: &WindowsServiceStore::new(),
            tasks: &WindowsTaskStore::new(),
            signatures: &WindowsSignatureVerifier::new(),
            software: &WindowsInstalledSoftware::new(),
            drives: &WindowsDriveHealth::new(),
            power: &WindowsPowerSource::new(),
            runner: &runner,
            elevation: Some(&elevation),
            free_space: &WindowsFreeSpace::new(),
            volume: &volume,
            folders: &folders,
            in_use: &WindowsInUse::new(),
            processes: &WindowsResourceProbe::new(),
            environment: &environment,
            leftover_roots: &roots,
            measure_roots: &measure_roots,
            quarantine_volume: None,
        };
        let now = || FileTime::from_system_time(SystemTime::now()).unwrap_or(FileTime(0));
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let mut context = CareContext {
            localizer,
            data: &data,
            cancel,
            now: &now,
            out: &mut stdout,
            notices: &mut stderr,
        };
        let finish: Finish = run_system(command, deps, &mut context)?;
        let code: ExitCode = match finish {
            Finish::Done => ExitCode::SUCCESS,
            Finish::Problems => ExitCode::from(EXIT_PROBLEMS),
            Finish::Cancelled => ExitCode::from(EXIT_CANCELLED),
        }; // End of match finish.

        Ok(code)
    } // End of fn system_command.

    /// The process environment as exact UTF-16 pairs (display and program lookup only).
    fn environment() -> Vec<(WideText, WideText)> {
        std::env::vars_os()
            .map(|(name, value)| (wide(&name), wide(&value)))
            .collect()
    } // End of fn environment.

    /// `text` as exact UTF-16 units.
    fn wide(text: &OsString) -> WideText {
        let units: Vec<u16> = text.encode_wide().collect();

        WideText::from_units(units)
    } // End of fn wide.

    /// The first mount point of every fixed volume (measured before and after uninstalls).
    fn fixed_volume_roots(volume: &WindowsVolumeSource) -> Vec<PathBuf> {
        // Without a volume list no uninstall runs (the executor needs a before reading).
        let volumes: Vec<VolumeInfo> = volume.volumes().unwrap_or_default();

        volumes
            .into_iter()
            .filter(|info| info.media == MediaKind::Fixed)
            .filter_map(|info| info.mount_points.into_iter().next())
            .collect()
    } // End of fn fixed_volume_roots.
} // End of mod system.

/// The Windows composition of the Phase 4 commands (`recover ...`).
#[cfg(windows)]
mod recover {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::SystemTime;

    use candor_cli::CliError;
    use candor_cli::care::{CareContext, Finish};
    use candor_cli::data_dir::DataDir;
    use candor_cli::i18n::Localizer;
    use candor_cli::recover::{RecoverDeps, run_recover};
    use candor_cli::recover_args::RecoverCommand;
    use candor_core::elevation::protocol::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
    use candor_core::recovery::FsKind;
    use candor_core::recovery::limits::SourceFileSystem;
    use candor_os::{CancelToken, FileTime, OsError, RecycleBinListing, VolumeInfo, VolumeSource};
    use candor_os_windows::content::WindowsContentReader;
    use candor_os_windows::elevation::WindowsElevation;
    use candor_os_windows::free_space::WindowsFreeSpace;
    use candor_os_windows::image_file::WindowsRawVolumeReader;
    use candor_os_windows::pipe::FrameLimits;
    use candor_os_windows::recovered_files::WindowsRecoveredFiles;
    use candor_os_windows::recycle_listing::{WindowsRecycleBinReader, list_drive};
    use candor_os_windows::token::current_user_sid_string;
    use candor_os_windows::volume_identity::WindowsVolumeIdentity;
    use candor_os_windows::walker::WindowsVolumeSource;

    use super::EXIT_CANCELLED;

    /// The exit code when a run finished with items not done.
    const EXIT_PROBLEMS: u8 = 1;

    /// Runs one Phase 4 command with the Windows implementations.
    pub fn recover_command(
        localizer: &Localizer,
        command: &RecoverCommand,
        cancel: &CancelToken,
    ) -> Result<ExitCode, CliError> {
        let data: DataDir = super::care::data_dir(command.common().data_dir.as_deref())?;
        let elevation = WindowsElevation::next_to_current_exe(FrameLimits {
            request_bytes: MAX_REQUEST_BYTES,
            response_bytes: MAX_RESPONSE_BYTES,
        })?;
        let volumes: Vec<VolumeInfo> = WindowsVolumeSource::new().volumes().unwrap_or_default();
        let file_system_of = |root: &Path| volume_file_system(&volumes, root);
        let lister = |root: &Path, token: &CancelToken| drive_listing(root, token);
        let deps = RecoverDeps {
            images: &WindowsRawVolumeReader::new(),
            identity: &WindowsVolumeIdentity::new(),
            recycle: &WindowsRecycleBinReader::new(),
            list_drive: &lister,
            writer: &WindowsRecoveredFiles::new(),
            content: &WindowsContentReader::new(),
            free_space: &WindowsFreeSpace::new(),
            sessions: Some(&elevation),
            volume_file_system: &file_system_of,
            system_root: system_root(),
        };
        let now = || FileTime::from_system_time(SystemTime::now()).unwrap_or(FileTime(0));
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let mut context = CareContext {
            localizer,
            data: &data,
            cancel,
            now: &now,
            out: &mut stdout,
            notices: &mut stderr,
        };
        let finish: Finish = run_recover(command, &deps, &mut context)?;
        let code: ExitCode = match finish {
            Finish::Done => ExitCode::SUCCESS,
            Finish::Problems => ExitCode::from(EXIT_PROBLEMS),
            Finish::Cancelled => ExitCode::from(EXIT_CANCELLED),
        }; // End of match finish.

        Ok(code)
    } // End of fn recover_command.

    /// The Recycle Bin of one drive root, for the current user's SID folder.
    fn drive_listing(root: &Path, cancel: &CancelToken) -> Result<RecycleBinListing, OsError> {
        let sid: OsString = OsString::from(current_user_sid_string()?);
        let mut listing = RecycleBinListing::default();

        list_drive(root, &sid, cancel, &mut listing)?;
        Ok(listing)
    } // End of fn drive_listing.

    /// The file system a mounted volume reports, by one of its mount points.
    fn volume_file_system(volumes: &[VolumeInfo], root: &Path) -> SourceFileSystem {
        let found: Option<&VolumeInfo> = volumes.iter().find(|info| {
            info.mount_points
                .iter()
                .any(|mount| mount.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
        });

        match found.map(|info| info.file_system.to_ascii_uppercase()) {
            Some(name) if name == "NTFS" => SourceFileSystem::Supported(FsKind::Ntfs),
            Some(name) if name == "EXFAT" => SourceFileSystem::Supported(FsKind::Exfat),
            Some(name) if name == "FAT32" => SourceFileSystem::Supported(FsKind::Fat32),
            Some(name) if name == "REFS" => SourceFileSystem::Refs,
            _ => SourceFileSystem::Unknown,
        } // End of match file system.
    } // End of fn volume_file_system.

    /// `%SystemDrive%\`, the running Windows volume (read from the environment only).
    fn system_root() -> Option<PathBuf> {
        std::env::var_os("SystemDrive").map(|drive| {
            let mut root: OsString = drive;

            root.push("\\");
            PathBuf::from(root)
        })
    } // End of fn system_root.
} // End of mod recover.

/// The Windows composition of `candor schedule` (Phase 5): Task Scheduler for the current
/// user, this `candor.exe` as every task's program, and the built-in rules.
#[cfg(windows)]
mod schedule {
    use std::path::PathBuf;
    use std::process::ExitCode;

    use candor_cli::CliError;
    use candor_cli::care::BUILT_IN_RULES;
    use candor_cli::data_dir::DataDir;
    use candor_cli::i18n::Localizer;
    use candor_cli::schedule::{ScheduleArgs, ScheduleSystem, run_schedule};
    use candor_os_windows::tasks::WindowsTaskStore;
    use candor_rules::{RuleSet, load_rule_set};

    /// Runs one `schedule` command.
    pub fn schedule_command(
        localizer: &Localizer,
        args: &ScheduleArgs,
    ) -> Result<ExitCode, CliError> {
        let data: DataDir = super::care::data_dir(args.common.data_dir.as_deref())?;
        let program: PathBuf =
            std::env::current_exe().map_err(|source| CliError::ProgramPath { source })?;
        let rules: RuleSet = load_rule_set(BUILT_IN_RULES)?;
        let tasks = WindowsTaskStore::new();
        let system = ScheduleSystem {
            tasks: &tasks,
            cli_program: &program,
            rules: &rules,
        };

        run_schedule(
            args,
            system,
            &data,
            localizer,
            &mut std::io::stdout().lock(),
        )?;
        Ok(ExitCode::SUCCESS)
    } // End of fn schedule_command.
} // End of mod schedule.

/// Other systems: Candor reads Windows-only data.
#[cfg(not(windows))]
mod platform {
    use std::process::ExitCode;

    use candor_cli::CliError;
    use candor_cli::args::Invocation;
    use candor_cli::i18n::Localizer;

    /// Says that this system is not supported.
    pub fn run(localizer: &Localizer, _invocation: Invocation) -> Result<ExitCode, CliError> {
        eprintln!("{}", localizer.text("cli-unsupported-os"));
        Ok(ExitCode::FAILURE)
    } // End of fn run.
} // End of mod platform.
