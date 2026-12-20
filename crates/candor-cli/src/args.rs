//! The command line: the clap command with localized help, parsed into typed requests.
//!
//! ```text
//! candor scan <path|drive> [--json] [--top N] [--old-days N] [--duplicates]
//!             [--min-dup-size BYTES] [--empty-folders] [--broken-shortcuts]
//! candor scan --report-only --profile NAME [--data-dir DIR]   (the scheduled scan)
//! candor resources [--json] [--watch SECONDS] [--samples N] [--self-cost]
//! candor schedule ... | candor privacy ...   (see [`crate::schedule`], [`crate::privacy`])
//! ```

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use candor_core::storage::analyses::duplicates::DEFAULT_MIN_SIZE;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use crate::care_args::{self, CareCommand};
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::privacy::{self, PrivacyArgs};
use crate::recover_args::{self, RecoverCommand};
use crate::schedule::{self, ScheduleArgs};
use crate::system_args::{self, SystemCommand};

/// Rows shown per list when `--top` is not given.
pub const DEFAULT_TOP: usize = 20;
/// The largest accepted `--top`.
pub const MAX_TOP: u32 = 10_000;
/// The largest accepted `--old-days` (about 100 years).
pub const MAX_OLD_DAYS: u64 = 36_500;
/// The largest accepted `--watch` interval, in seconds.
pub const MAX_WATCH_SECONDS: u64 = 3_600;
/// The largest accepted `--samples`.
pub const MAX_SAMPLES: u32 = 100_000;

/// Subcommand and argument ids (clap ids, not message ids).
const SCAN: &str = "scan";
const RESOURCES: &str = "resources";
const TARGET: &str = "target";
const JSON: &str = "json";
const TOP: &str = "top";
const OLD_DAYS: &str = "old-days";
const DUPLICATES: &str = "duplicates";
const MIN_DUP_SIZE: &str = "min-dup-size";
const EMPTY_FOLDERS: &str = "empty-folders";
const BROKEN_SHORTCUTS: &str = "broken-shortcuts";
const WATCH: &str = "watch";
const SAMPLES: &str = "samples";
const SELF_COST: &str = "self-cost";
const FAST: &str = "fast";
const ALLOW_ADMIN: &str = "allow-admin";
const REPORT_ONLY: &str = "report-only";
const PROFILE: &str = "profile";
const DATA_DIR: &str = "data-dir";

/// How a report is written to standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Plain text for people.
    Text,
    /// The versioned JSON schema.
    Json,
} // End of enum OutputFormat.

/// The opt-in duplicate search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateSearch {
    /// Files smaller than this are not compared.
    pub min_size: u64,
} // End of struct DuplicateSearch.

/// `candor scan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanArgs {
    /// The folder or drive as typed (see [`resolve_target`]).
    pub target: PathBuf,
    /// Text or JSON.
    pub format: OutputFormat,
    /// Rows per list.
    pub top: usize,
    /// List files last written at least this many days ago.
    pub old_days: Option<u64>,
    /// Search for duplicates (reads file content).
    pub duplicates: Option<DuplicateSearch>,
    /// List empty folders.
    pub empty_folders: bool,
    /// Check `.lnk` shortcuts (reads shortcut files, probes targets by attributes).
    pub broken_shortcuts: bool,
    /// `--fast --allow-admin`: build the tree from the volume's MFT through the elevated
    /// helper (A10); the target must be an NTFS drive root. Never the default.
    pub fast: bool,
    /// `--report-only --profile NAME`: the scheduled scan; the target comes from the profile
    /// and the result is recorded in the data folder (`target` is empty until then).
    pub report_only: Option<ReportOnly>,
} // End of struct ScanArgs.

/// The scheduled scan's options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportOnly {
    /// The scan profile name (`<data dir>\profiles\NAME.toml`).
    pub profile: String,
    /// `--data-dir`: the data folder instead of the default.
    pub data_dir: Option<PathBuf>,
} // End of struct ReportOnly.

/// `candor resources`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourcesArgs {
    /// Text or JSON.
    pub format: OutputFormat,
    /// Print a report every interval until Ctrl+C (or until `samples` are taken).
    pub watch: Option<Duration>,
    /// How many samples to take.
    pub samples: Option<u32>,
    /// Also report Candor's own memory and CPU cost.
    pub self_cost: bool,
} // End of struct ResourcesArgs.

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `candor scan`.
    Scan(ScanArgs),
    /// `candor resources`.
    Resources(ResourcesArgs),
    /// A Phase 2 command (`clean`, `undo`, `quarantine`, `history`, `report`, `exclude`,
    /// `audit`).
    Care(CareCommand),
    /// A Phase 3 command (`startup`, `software`, `disks`).
    System(SystemCommand),
    /// A Phase 4 command (`recover ...`), separate from `undo`.
    Recover(RecoverCommand),
    /// A Phase 5 `schedule` command.
    Schedule(ScheduleArgs),
    /// A Phase 5 `privacy` command (part G).
    Privacy(PrivacyArgs),
} // End of enum Invocation.

/// Builds the clap command with every help text from `cli.ftl`.
#[must_use]
pub fn command(localizer: &Localizer) -> Command {
    Command::new("candor")
        .version(env!("CARGO_PKG_VERSION"))
        .about(localizer.text("cli-about"))
        .after_help(localizer.text("cli-after-help"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(scan_command(localizer))
        .subcommand(resources_command(localizer))
        .subcommands(care_args::subcommands(localizer))
        .subcommands(system_args::subcommands(localizer))
        .subcommand(recover_args::subcommand(localizer))
        .subcommand(schedule::command(localizer))
        .subcommand(privacy::command(localizer))
} // End of fn command.

/// The `scan` subcommand.
fn scan_command(localizer: &Localizer) -> Command {
    Command::new(SCAN)
        .about(localizer.text("cli-scan-about"))
        .arg(
            Arg::new(TARGET)
                .value_name("PATH|DRIVE")
                .required_unless_present(REPORT_ONLY)
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-target")),
        )
        .arg(json_arg(localizer))
        .arg(
            Arg::new(TOP)
                .long(TOP)
                .value_name("N")
                .value_parser(value_parser!(u32).range(1..=i64::from(MAX_TOP)))
                .help(localizer.text("cli-arg-top")),
        )
        .arg(
            Arg::new(OLD_DAYS)
                .long(OLD_DAYS)
                .value_name("N")
                .value_parser(value_parser!(u64).range(1..=MAX_OLD_DAYS))
                .help(localizer.text("cli-arg-old-days")),
        )
        .arg(flag(DUPLICATES, localizer.text("cli-arg-duplicates")))
        .arg(
            Arg::new(MIN_DUP_SIZE)
                .long(MIN_DUP_SIZE)
                .value_name("BYTES")
                .requires(DUPLICATES)
                .value_parser(value_parser!(u64).range(1..))
                .help(localizer.text("cli-arg-min-dup-size")),
        )
        .arg(flag(EMPTY_FOLDERS, localizer.text("cli-arg-empty-folders")))
        .arg(flag(
            BROKEN_SHORTCUTS,
            localizer.text("cli-arg-broken-shortcuts"),
        ))
        .arg(flag(FAST, localizer.text("cli-arg-fast")).requires(ALLOW_ADMIN))
        .arg(flag(ALLOW_ADMIN, localizer.text("cli-arg-allow-admin-fast")).requires(FAST))
        .arg(
            flag(REPORT_ONLY, localizer.text("cli-arg-report-only"))
                .requires(PROFILE)
                .conflicts_with_all([TARGET, FAST, JSON]),
        )
        .arg(
            Arg::new(PROFILE)
                .long(PROFILE)
                .value_name("NAME")
                .requires(REPORT_ONLY)
                .help(localizer.text("cli-arg-profile")),
        )
        .arg(
            Arg::new(DATA_DIR)
                .long(DATA_DIR)
                .value_name("DIR")
                .requires(REPORT_ONLY)
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-data-dir")),
        )
} // End of fn scan_command.

/// The `resources` subcommand.
fn resources_command(localizer: &Localizer) -> Command {
    Command::new(RESOURCES)
        .about(localizer.text("cli-resources-about"))
        .arg(json_arg(localizer))
        .arg(
            Arg::new(WATCH)
                .long(WATCH)
                .value_name("SECONDS")
                .value_parser(value_parser!(u64).range(1..=MAX_WATCH_SECONDS))
                .help(localizer.text("cli-arg-watch")),
        )
        .arg(
            Arg::new(SAMPLES)
                .long(SAMPLES)
                .value_name("N")
                .value_parser(value_parser!(u32).range(1..=i64::from(MAX_SAMPLES)))
                .help(localizer.text("cli-arg-samples")),
        )
        .arg(flag(SELF_COST, localizer.text("cli-arg-self-cost")))
} // End of fn resources_command.

/// The `--json` switch shared by both subcommands.
fn json_arg(localizer: &Localizer) -> Arg {
    flag(JSON, localizer.text("cli-arg-json"))
} // End of fn json_arg.

/// A `--name` switch with no value.
fn flag(id: &'static str, help: String) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
} // End of fn flag.

/// Parses a command line (the first item is the program name).
///
/// # Errors
///
/// The clap error for help, version and usage mistakes; `clap::Error::exit` prints it and
/// picks the exit code.
pub fn parse<I, T>(localizer: &Localizer, args: I) -> Result<Invocation, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches: ArgMatches = command(localizer).try_get_matches_from(args)?;

    invocation_from(&matches)
} // End of fn parse.

/// Turns clap's matches into an [`Invocation`].
fn invocation_from(matches: &ArgMatches) -> Result<Invocation, clap::Error> {
    match matches.subcommand() {
        Some((SCAN, scan)) => Ok(Invocation::Scan(scan_args(scan))),
        Some((RESOURCES, resources)) => Ok(Invocation::Resources(resources_args(resources))),
        Some((name, care)) if care_args::is_care_subcommand(name) => {
            care_args::care_command(name, care).map(Invocation::Care)
        }
        Some((name, system)) if system_args::is_system_subcommand(name) => {
            system_args::system_command(name, system).map(Invocation::System)
        }
        Some((name, recover)) if recover_args::is_recover_subcommand(name) => {
            recover_args::recover_command(recover).map(Invocation::Recover)
        }
        Some((name, matches)) if schedule::is_schedule_subcommand(name) => {
            schedule::schedule_args(matches).map(Invocation::Schedule)
        }
        Some((name, matches)) if privacy::is_privacy_subcommand(name) => {
            privacy::privacy_args(matches).map(Invocation::Privacy)
        }
        // `subcommand_required` makes clap refuse this first; kept as an error, not a panic.
        _ => Err(clap::Error::new(ErrorKind::MissingSubcommand)),
    } // End of match subcommand.
} // End of fn invocation_from.

/// Reads the `scan` matches.
fn scan_args(matches: &ArgMatches) -> ScanArgs {
    let target: PathBuf = matches
        .get_one::<OsString>(TARGET)
        .map(PathBuf::from)
        .unwrap_or_default();
    let top: usize = matches
        .get_one::<u32>(TOP)
        .and_then(|value| usize::try_from(*value).ok())
        .unwrap_or(DEFAULT_TOP);
    let min_size: u64 = matches
        .get_one::<u64>(MIN_DUP_SIZE)
        .copied()
        .unwrap_or(DEFAULT_MIN_SIZE);
    let duplicates: Option<DuplicateSearch> = matches
        .get_flag(DUPLICATES)
        .then_some(DuplicateSearch { min_size });

    ScanArgs {
        target,
        format: format_of(matches),
        top,
        old_days: matches.get_one::<u64>(OLD_DAYS).copied(),
        duplicates,
        empty_folders: matches.get_flag(EMPTY_FOLDERS),
        broken_shortcuts: matches.get_flag(BROKEN_SHORTCUTS),
        fast: matches.get_flag(FAST),
        report_only: report_only_of(matches),
    }
} // End of fn scan_args.

/// The `--report-only --profile NAME` options, when given.
fn report_only_of(matches: &ArgMatches) -> Option<ReportOnly> {
    let profile: &String = matches.get_one::<String>(PROFILE)?;

    Some(ReportOnly {
        profile: profile.clone(),
        data_dir: matches.get_one::<OsString>(DATA_DIR).map(PathBuf::from),
    })
} // End of fn report_only_of.

/// Reads the `resources` matches.
fn resources_args(matches: &ArgMatches) -> ResourcesArgs {
    let watch: Option<Duration> = matches
        .get_one::<u64>(WATCH)
        .map(|seconds| Duration::from_secs(*seconds));

    ResourcesArgs {
        format: format_of(matches),
        watch,
        samples: matches.get_one::<u32>(SAMPLES).copied(),
        self_cost: matches.get_flag(SELF_COST),
    }
} // End of fn resources_args.

/// `--json` or text.
fn format_of(matches: &ArgMatches) -> OutputFormat {
    let wants_json: bool = matches.get_flag(JSON);

    if wants_json {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    } // End of if wants_json.
} // End of fn format_of.

/// Turns the typed target into an absolute path without touching the file system.
///
/// A drive letter with a colon (`C:` or `c:`) means the root of that drive (`C:\`), not the
/// current folder on it. Anything else is made absolute against the current folder.
///
/// # Errors
///
/// [`CliError::Target`] when the target is empty or the current folder is unknown.
pub fn resolve_target(target: &Path) -> Result<PathBuf, CliError> {
    let drive_root: Option<PathBuf> = drive_root_of(target.as_os_str());

    match drive_root {
        Some(root) => Ok(root),
        None => std::path::absolute(target).map_err(|source| CliError::Target {
            path: target.to_path_buf(),
            source,
        }),
    } // End of match drive_root.
} // End of fn resolve_target.

/// `X:\` when `text` is exactly a drive letter and a colon.
fn drive_root_of(text: &OsStr) -> Option<PathBuf> {
    let text: &str = text.to_str()?;
    let mut characters = text.chars();
    let letter: char = characters.next()?;
    let has_colon = characters.next() == Some(':');
    let is_drive = letter.is_ascii_alphabetic() && has_colon && characters.next().is_none();

    is_drive.then(|| PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase())))
} // End of fn drive_root_of.

#[cfg(test)]
mod tests {
    use super::*;

    fn localizer() -> Localizer {
        Localizer::en_us().unwrap()
    } // End of fn localizer.

    fn parse_ok(line: &[&str]) -> Invocation {
        parse(&localizer(), line.iter().copied()).unwrap()
    } // End of fn parse_ok.

    #[test]
    fn scan_defaults_are_read_only_and_small() {
        let invocation = parse_ok(&["candor", "scan", "D:\\data"]);

        let expected = ScanArgs {
            target: PathBuf::from("D:\\data"),
            format: OutputFormat::Text,
            top: DEFAULT_TOP,
            old_days: None,
            duplicates: None,
            empty_folders: false,
            broken_shortcuts: false,
            fast: false,
            report_only: None,
        };
        assert_eq!(invocation, Invocation::Scan(expected));
    } // End of fn scan_defaults_are_read_only_and_small.

    #[test]
    fn scheduled_scan_takes_the_task_arguments_and_needs_a_profile() {
        let invocation = parse_ok(&["candor", "scan", "--report-only", "--profile", "home"]);
        let Invocation::Scan(scan) = invocation else {
            panic!("scan expected");
        }; // End of let-else scan.
        let localizer = localizer();

        assert_eq!(
            scan.report_only,
            Some(ReportOnly {
                profile: "home".to_owned(),
                data_dir: None
            })
        );
        assert!(parse(&localizer, ["candor", "scan", "--report-only"]).is_err());
        assert!(parse(&localizer, ["candor", "scan", "--profile", "home"]).is_err());
        assert!(
            parse(
                &localizer,
                ["candor", "scan", "D:\\", "--report-only", "--profile", "x"]
            )
            .is_err()
        );
        assert!(parse(&localizer, ["candor", "scan"]).is_err());
    } // End of fn scheduled_scan_takes_the_task_arguments_and_needs_a_profile.

    #[test]
    fn fast_scan_needs_the_explicit_admin_choice() {
        let refused = parse(&localizer(), ["candor", "scan", "D:", "--fast"]);
        let admin_alone = parse(&localizer(), ["candor", "scan", "D:", "--allow-admin"]);
        let Invocation::Scan(scan) = parse_ok(&["candor", "scan", "D:", "--fast", "--allow-admin"])
        else {
            panic!("not a scan");
        };

        assert!(refused.is_err());
        assert!(admin_alone.is_err());
        assert!(scan.fast);
    } // End of fn fast_scan_needs_the_explicit_admin_choice.

    #[test]
    fn scan_reads_every_option() {
        let invocation = parse_ok(&[
            "candor",
            "scan",
            "C:",
            "--json",
            "--top",
            "5",
            "--old-days",
            "365",
            "--duplicates",
            "--min-dup-size",
            "4096",
            "--empty-folders",
            "--broken-shortcuts",
        ]);

        let Invocation::Scan(scan) = invocation else {
            panic!("expected scan");
        };
        assert_eq!(scan.format, OutputFormat::Json);
        assert_eq!(scan.top, 5);
        assert_eq!(scan.old_days, Some(365));
        assert_eq!(scan.duplicates, Some(DuplicateSearch { min_size: 4096 }));
        assert!(scan.empty_folders && scan.broken_shortcuts);
    } // End of fn scan_reads_every_option.

    #[test]
    fn duplicates_default_to_one_mebibyte() {
        let Invocation::Scan(scan) = parse_ok(&["candor", "scan", "x", "--duplicates"]) else {
            panic!("expected scan");
        };

        assert_eq!(
            scan.duplicates,
            Some(DuplicateSearch {
                min_size: 1024 * 1024
            })
        );
    } // End of fn duplicates_default_to_one_mebibyte.

    #[test]
    fn usage_mistakes_are_refused() {
        let localizer = localizer();
        let refused: [&[&str]; 6] = [
            &["candor"],
            &["candor", "scan"],
            &["candor", "scan", "x", "--top", "0"],
            &["candor", "scan", "x", "--min-dup-size", "10"],
            &["candor", "resources", "--watch", "0"],
            &["candor", "resources", "--samples", "nope"],
        ];

        for line in refused {
            assert!(parse(&localizer, line.iter().copied()).is_err(), "{line:?}");
        } // End of for line.
    } // End of fn usage_mistakes_are_refused.

    #[test]
    fn resources_reads_every_option() {
        let invocation = parse_ok(&[
            "candor",
            "resources",
            "--json",
            "--watch",
            "3",
            "--samples",
            "4",
            "--self-cost",
        ]);

        let expected = ResourcesArgs {
            format: OutputFormat::Json,
            watch: Some(Duration::from_secs(3)),
            samples: Some(4),
            self_cost: true,
        };
        assert_eq!(invocation, Invocation::Resources(expected));
    } // End of fn resources_reads_every_option.

    #[test]
    fn drive_letters_mean_the_drive_root() {
        assert_eq!(
            resolve_target(Path::new("c:")).unwrap(),
            PathBuf::from("C:\\")
        );
        assert_eq!(
            resolve_target(Path::new("D:\\")).unwrap(),
            PathBuf::from("D:\\")
        );
        assert!(resolve_target(Path::new("relative")).unwrap().is_absolute());
        assert!(resolve_target(Path::new("")).is_err());
    } // End of fn drive_letters_mean_the_drive_root.

    #[test]
    fn help_text_comes_from_the_ftl_file() {
        let help: String = command(&localizer())
            .find_subcommand_mut(SCAN)
            .unwrap()
            .render_help()
            .to_string();

        assert!(help.contains(&localizer().text("cli-arg-duplicates")));
    } // End of fn help_text_comes_from_the_ftl_file.
} // End of mod tests.
