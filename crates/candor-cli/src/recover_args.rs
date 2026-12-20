//! The command line of `candor recover` (part H.2, Phase 4): the limits panel, the Recycle
//! Bin, recovery scans of an image file or a volume, imaging a volume, and the confirmed
//! restore. Recovery never shares a verb with `candor undo` (part H.1).
//!
//! No subcommand asks for administrator rights by default: reading a raw volume needs
//! `--allow-admin`, given by the user for that one command, and the reason is printed first.

use std::ffi::OsString;
use std::path::PathBuf;

use candor_core::recovery::CarveScope;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};

use crate::care_args::ReportFormat;
use crate::i18n::Localizer;

/// The most candidates a scan keeps when `--max-candidates` is not given.
pub const DEFAULT_MAX_CANDIDATES: usize = 100_000;

/// Subcommand and argument ids (clap ids, not message ids).
const RECOVER: &str = "recover";
const LIMITS: &str = "limits";
const RECYCLE_BIN: &str = "recycle-bin";
const SCAN: &str = "scan";
const IMAGE_COMMAND: &str = "image";
const RESTORE: &str = "restore";
const IMAGE: &str = "image-file";
const IMAGE_FLAG: &str = "image";
const VOLUME: &str = "volume";
const SOURCE_GROUP: &str = "source";
const DEEP: &str = "deep";
const TO: &str = "to";
const DRIVE: &str = "drive";
const MAX_CANDIDATES: &str = "max-candidates";
const ALLOW_ADMIN: &str = "allow-admin";
const PLAN_ID: &str = "plan";
const CONFIRM: &str = "confirm";
const ITEM: &str = "item";
const DRY_RUN: &str = "dry-run";
const FORMAT: &str = "format";
const DATA_DIR: &str = "data-dir";
const JSON: &str = "json";

/// What a recovery command reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverSource {
    /// A raw `.img`/`.dd` image file (no admin).
    Image(PathBuf),
    /// A mounted volume such as `E:` (admin, through the helper's read-only block reads).
    Volume(OsString),
} // End of enum RecoverSource.

/// The options every recover subcommand takes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoverCommon {
    /// `--data-dir`: where plans, reports, history and the audit log are kept.
    pub data_dir: Option<PathBuf>,
    /// `--json`: the machine-readable form.
    pub json: bool,
} // End of struct RecoverCommon.

/// `candor recover limits`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsArgs {
    /// The source the panel is filled in for.
    pub source: RecoverSource,
    /// Shared options.
    pub common: RecoverCommon,
} // End of struct LimitsArgs.

/// `candor recover recycle-bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinArgs {
    /// `--drive`: one drive root (or folder holding `$Recycle.Bin`); every fixed drive when
    /// absent.
    pub drive: Option<PathBuf>,
    /// `--to`: build and save a restore plan writing under this folder.
    pub to: Option<PathBuf>,
    /// Shared options.
    pub common: RecoverCommon,
} // End of struct RecycleBinArgs.

/// `candor recover scan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverScanArgs {
    /// The source.
    pub source: RecoverSource,
    /// `--deep`: the deep scan scope.
    pub deep: CarveScope,
    /// `--to`: build and save a restore plan writing under this folder.
    pub to: Option<PathBuf>,
    /// `--max-candidates`.
    pub max_candidates: usize,
    /// `--allow-admin`: the user's explicit choice to start the helper for a volume.
    pub allow_admin: bool,
    /// Shared options.
    pub common: RecoverCommon,
} // End of struct RecoverScanArgs.

/// `candor recover image`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageArgs {
    /// The volume to copy.
    pub volume: OsString,
    /// The new image file (never overwritten; on another volume and disk).
    pub to: PathBuf,
    /// `--allow-admin` (required: raw volume reads need administrator rights).
    pub allow_admin: bool,
    /// Shared options.
    pub common: RecoverCommon,
} // End of struct ImageArgs.

/// `candor recover restore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverRestoreArgs {
    /// The saved plan id.
    pub plan: String,
    /// The confirmation code (the plan hash) shown when the plan was made.
    pub confirm: String,
    /// `--item`: the candidate numbers to restore; every planned item when absent.
    pub items: Option<Vec<u32>>,
    /// `--dry-run`: show what would be written and check the destination, write nothing.
    pub dry_run: bool,
    /// `--allow-admin`: needed when the plan's source is a volume.
    pub allow_admin: bool,
    /// The result format.
    pub format: ReportFormat,
    /// Shared options.
    pub common: RecoverCommon,
} // End of struct RecoverRestoreArgs.

/// A parsed `candor recover` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverCommand {
    /// `recover limits`.
    Limits(LimitsArgs),
    /// `recover recycle-bin`.
    RecycleBin(RecycleBinArgs),
    /// `recover scan`.
    Scan(RecoverScanArgs),
    /// `recover image`.
    Image(ImageArgs),
    /// `recover restore`.
    Restore(RecoverRestoreArgs),
} // End of enum RecoverCommand.

impl RecoverCommand {
    /// The shared options of the command.
    #[must_use]
    pub fn common(&self) -> &RecoverCommon {
        match self {
            Self::Limits(args) => &args.common,
            Self::RecycleBin(args) => &args.common,
            Self::Scan(args) => &args.common,
            Self::Image(args) => &args.common,
            Self::Restore(args) => &args.common,
        } // End of match self.
    } // End of fn common.
} // End of impl RecoverCommand.

/// The `recover` subcommand, with every help text from `cli.ftl`.
#[must_use]
pub fn subcommand(localizer: &Localizer) -> Command {
    Command::new(RECOVER)
        .about(localizer.text("cli-recover-about"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(limits_command(localizer))
        .subcommand(recycle_bin_command(localizer))
        .subcommand(scan_command(localizer))
        .subcommand(image_command(localizer))
        .subcommand(restore_command(localizer))
} // End of fn subcommand.

/// Whether `name` is the recover subcommand.
#[must_use]
pub fn is_recover_subcommand(name: &str) -> bool {
    name == RECOVER
} // End of fn is_recover_subcommand.

/// `recover limits (--image FILE | --volume X:)`.
fn limits_command(localizer: &Localizer) -> Command {
    with_source(
        leaf(localizer, LIMITS, "cli-recover-limits-about"),
        localizer,
    )
} // End of fn limits_command.

/// `recover recycle-bin [--drive ROOT] [--to DIR]`.
fn recycle_bin_command(localizer: &Localizer) -> Command {
    leaf(localizer, RECYCLE_BIN, "cli-recover-recycle-bin-about")
        .arg(path_arg(
            DRIVE,
            "ROOT",
            localizer.text("cli-arg-recover-drive"),
        ))
        .arg(path_arg(TO, "DIR", localizer.text("cli-arg-recover-to")).requires(DRIVE))
} // End of fn recycle_bin_command.

/// `recover scan (--image FILE | --volume X: --allow-admin) [--deep ...] [--to DIR]`.
fn scan_command(localizer: &Localizer) -> Command {
    with_source(leaf(localizer, SCAN, "cli-recover-scan-about"), localizer)
        .mut_arg(VOLUME, |volume| volume.requires(ALLOW_ADMIN))
        .arg(
            Arg::new(DEEP)
                .long(DEEP)
                .value_name("SCOPE")
                .value_parser(["off", "free", "whole"])
                .default_value("free")
                .help(localizer.text("cli-arg-recover-deep")),
        )
        .arg(path_arg(TO, "DIR", localizer.text("cli-arg-recover-to")))
        .arg(
            Arg::new(MAX_CANDIDATES)
                .long(MAX_CANDIDATES)
                .value_name("N")
                .value_parser(value_parser!(u32).range(1..=1_000_000))
                .help(localizer.text("cli-arg-recover-max-candidates")),
        )
        .arg(admin_flag(localizer))
} // End of fn scan_command.

/// `recover image --volume X: --to FILE --allow-admin`.
fn image_command(localizer: &Localizer) -> Command {
    leaf(localizer, IMAGE_COMMAND, "cli-recover-image-about")
        .arg(
            Arg::new(VOLUME)
                .long(VOLUME)
                .value_name("X:")
                .required(true)
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-recover-volume")),
        )
        .arg(path_arg(TO, "FILE", localizer.text("cli-arg-recover-image-to")).required(true))
        .arg(admin_flag(localizer).required(true))
} // End of fn image_command.

/// `recover restore --plan ID --confirm CODE [--item N]... [--dry-run]`.
fn restore_command(localizer: &Localizer) -> Command {
    leaf(localizer, RESTORE, "cli-recover-restore-about")
        .arg(
            Arg::new(PLAN_ID)
                .long(PLAN_ID)
                .value_name("ID")
                .required(true)
                .help(localizer.text("cli-arg-plan")),
        )
        .arg(
            Arg::new(CONFIRM)
                .long(CONFIRM)
                .value_name("CODE")
                .required(true)
                .help(localizer.text("cli-arg-confirm")),
        )
        .arg(
            Arg::new(ITEM)
                .long(ITEM)
                .value_name("N")
                .action(ArgAction::Append)
                .value_parser(value_parser!(u32))
                .help(localizer.text("cli-arg-recover-item")),
        )
        .arg(flag(DRY_RUN, localizer.text("cli-arg-dry-run")))
        .arg(admin_flag(localizer))
        .arg(
            Arg::new(FORMAT)
                .long(FORMAT)
                .value_name("FORMAT")
                .value_parser(["text", "json", "markdown"])
                .default_value("text")
                .conflicts_with(JSON)
                .help(localizer.text("cli-arg-recover-format")),
        )
} // End of fn restore_command.

/// Adds the required `--image FILE | --volume X:` choice.
fn with_source(command: Command, localizer: &Localizer) -> Command {
    command
        .arg(
            Arg::new(IMAGE)
                .long(IMAGE_FLAG)
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .help(localizer.text("cli-arg-recover-image")),
        )
        .arg(
            Arg::new(VOLUME)
                .long(VOLUME)
                .value_name("X:")
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-recover-volume")),
        )
        .group(
            ArgGroup::new(SOURCE_GROUP)
                .args([IMAGE, VOLUME])
                .required(true),
        )
} // End of fn with_source.

/// A runnable command with `--data-dir` and `--json`.
fn leaf(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(localizer.text(about))
        .arg(
            Arg::new(DATA_DIR)
                .long(DATA_DIR)
                .value_name("DIR")
                .value_parser(value_parser!(PathBuf))
                .help(localizer.text("cli-arg-data-dir")),
        )
        .arg(flag(JSON, localizer.text("cli-arg-json")))
} // End of fn leaf.

/// `--allow-admin` for recovery.
fn admin_flag(localizer: &Localizer) -> Arg {
    flag(ALLOW_ADMIN, localizer.text("cli-arg-recover-allow-admin"))
} // End of fn admin_flag.

/// A `--name VALUE` path argument.
fn path_arg(id: &'static str, value_name: &'static str, help: String) -> Arg {
    Arg::new(id)
        .long(id)
        .value_name(value_name)
        .value_parser(value_parser!(PathBuf))
        .help(help)
} // End of fn path_arg.

/// A `--name` switch with no value.
fn flag(id: &'static str, help: String) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
} // End of fn flag.

/// Turns the matches of `recover` into a [`RecoverCommand`].
///
/// # Errors
///
/// A clap `MissingSubcommand` error when no recover subcommand was given, and a
/// `MissingRequiredArgument` error when a volume is read without `--allow-admin`.
pub fn recover_command(matches: &ArgMatches) -> Result<RecoverCommand, clap::Error> {
    match matches.subcommand() {
        Some((LIMITS, limits)) => Ok(RecoverCommand::Limits(LimitsArgs {
            source: source_of(limits)?,
            common: common_of(limits),
        })),
        Some((RECYCLE_BIN, bin)) => Ok(RecoverCommand::RecycleBin(RecycleBinArgs {
            drive: bin.get_one::<PathBuf>(DRIVE).cloned(),
            to: bin.get_one::<PathBuf>(TO).cloned(),
            common: common_of(bin),
        })),
        Some((SCAN, scan)) => scan_args(scan).map(RecoverCommand::Scan),
        Some((IMAGE_COMMAND, image)) => Ok(RecoverCommand::Image(image_args(image))),
        Some((RESTORE, restore)) => Ok(RecoverCommand::Restore(restore_args(restore))),
        _ => Err(clap::Error::new(ErrorKind::MissingSubcommand)),
    } // End of match subcommand.
} // End of fn recover_command.

/// The `scan` arguments; a volume without `--allow-admin` is refused before anything runs.
fn scan_args(matches: &ArgMatches) -> Result<RecoverScanArgs, clap::Error> {
    let source: RecoverSource = source_of(matches)?;
    let allow_admin: bool = matches.get_flag(ALLOW_ADMIN);
    let is_volume = matches!(source, RecoverSource::Volume(_));

    if is_volume && !allow_admin {
        return Err(clap::Error::new(ErrorKind::MissingRequiredArgument));
    } // End of if is_volume without allow_admin.

    let max_candidates: usize = matches
        .get_one::<u32>(MAX_CANDIDATES)
        .and_then(|value| usize::try_from(*value).ok())
        .unwrap_or(DEFAULT_MAX_CANDIDATES);

    Ok(RecoverScanArgs {
        source,
        deep: deep_of(matches),
        to: matches.get_one::<PathBuf>(TO).cloned(),
        max_candidates,
        allow_admin,
        common: common_of(matches),
    })
} // End of fn scan_args.

/// The `image` arguments (clap already required every one).
fn image_args(matches: &ArgMatches) -> ImageArgs {
    ImageArgs {
        volume: matches
            .get_one::<OsString>(VOLUME)
            .cloned()
            .unwrap_or_default(),
        to: matches.get_one::<PathBuf>(TO).cloned().unwrap_or_default(),
        allow_admin: matches.get_flag(ALLOW_ADMIN),
        common: common_of(matches),
    }
} // End of fn image_args.

/// The `restore` arguments.
fn restore_args(matches: &ArgMatches) -> RecoverRestoreArgs {
    let items: Option<Vec<u32>> = matches
        .get_many::<u32>(ITEM)
        .map(|values| values.copied().collect());

    RecoverRestoreArgs {
        plan: string_of(matches, PLAN_ID),
        confirm: string_of(matches, CONFIRM),
        items,
        dry_run: matches.get_flag(DRY_RUN),
        allow_admin: matches.get_flag(ALLOW_ADMIN),
        format: format_of(matches),
        common: common_of(matches),
    }
} // End of fn restore_args.

/// The `--image` or `--volume` choice (clap's group makes exactly one present).
fn source_of(matches: &ArgMatches) -> Result<RecoverSource, clap::Error> {
    let image: Option<&PathBuf> = matches.get_one::<PathBuf>(IMAGE);
    let volume: Option<&OsString> = matches.get_one::<OsString>(VOLUME);

    match (image, volume) {
        (Some(path), None) => Ok(RecoverSource::Image(path.clone())),
        (None, Some(letter)) => Ok(RecoverSource::Volume(letter.clone())),
        _ => Err(clap::Error::new(ErrorKind::ArgumentConflict)),
    } // End of match image and volume.
} // End of fn source_of.

/// The `--deep` scope.
fn deep_of(matches: &ArgMatches) -> CarveScope {
    match matches.get_one::<String>(DEEP).map(String::as_str) {
        Some("off") => CarveScope::Off,
        Some("whole") => CarveScope::WholeSource,
        _ => CarveScope::FreeSpace,
    } // End of match deep.
} // End of fn deep_of.

/// The `--format` of a restore (`--json` means JSON).
fn format_of(matches: &ArgMatches) -> ReportFormat {
    let is_json = matches.get_flag(JSON);

    match matches.get_one::<String>(FORMAT).map(String::as_str) {
        _ if is_json => ReportFormat::Json,
        Some("json") => ReportFormat::Json,
        Some("markdown") => ReportFormat::Markdown,
        _ => ReportFormat::Text,
    } // End of match format.
} // End of fn format_of.

/// A required string argument (clap enforces its presence).
fn string_of(matches: &ArgMatches, id: &str) -> String {
    matches.get_one::<String>(id).cloned().unwrap_or_default()
} // End of fn string_of.

/// The shared options.
fn common_of(matches: &ArgMatches) -> RecoverCommon {
    RecoverCommon {
        data_dir: matches.get_one::<PathBuf>(DATA_DIR).cloned(),
        json: matches.get_flag(JSON),
    }
} // End of fn common_of.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Invocation, parse};

    fn localizer() -> Localizer {
        Localizer::en_us().unwrap()
    } // End of fn localizer.

    fn recover(line: &[&str]) -> RecoverCommand {
        match parse(&localizer(), line).unwrap() {
            Invocation::Recover(command) => command,
            other => panic!("not a recover command: {other:?}"),
        } // End of match parse.
    } // End of fn recover.

    #[test]
    fn scan_of_an_image_needs_no_admin_and_deep_scans_free_space() {
        let command = recover(&["candor", "recover", "scan", "--image", "D:\\x.img"]);
        let RecoverCommand::Scan(scan) = command else {
            panic!("not a scan");
        };

        assert_eq!(
            scan.source,
            RecoverSource::Image(PathBuf::from("D:\\x.img"))
        );
        assert_eq!(scan.deep, CarveScope::FreeSpace);
        assert!(!scan.allow_admin);
        assert_eq!(scan.max_candidates, DEFAULT_MAX_CANDIDATES);
    } // End of fn scan_of_an_image_needs_no_admin_and_deep_scans_free_space.

    #[test]
    fn a_volume_scan_without_allow_admin_is_refused() {
        let refused = parse(
            &localizer(),
            ["candor", "recover", "scan", "--volume", "E:"],
        );
        let allowed = recover(&[
            "candor",
            "recover",
            "scan",
            "--volume",
            "E:",
            "--allow-admin",
            "--deep",
            "off",
        ]);

        assert!(refused.is_err());
        assert!(matches!(allowed, RecoverCommand::Scan(ref scan) if scan.deep == CarveScope::Off));
    } // End of fn a_volume_scan_without_allow_admin_is_refused.

    #[test]
    fn a_source_is_required_and_only_one() {
        let none = parse(&localizer(), ["candor", "recover", "limits"]);
        let both = parse(
            &localizer(),
            [
                "candor", "recover", "limits", "--image", "a.img", "--volume", "E:",
            ],
        );

        assert!(none.is_err());
        assert!(both.is_err());
    } // End of fn a_source_is_required_and_only_one.

    #[test]
    fn image_requires_allow_admin_and_a_destination() {
        let missing_admin = parse(
            &localizer(),
            [
                "candor",
                "recover",
                "image",
                "--volume",
                "E:",
                "--to",
                "F:\\e.img",
            ],
        );
        let full = recover(&[
            "candor",
            "recover",
            "image",
            "--volume",
            "E:",
            "--to",
            "F:\\e.img",
            "--allow-admin",
        ]);

        assert!(missing_admin.is_err());
        assert!(matches!(full, RecoverCommand::Image(ref image) if image.allow_admin));
    } // End of fn image_requires_allow_admin_and_a_destination.

    #[test]
    fn restore_reads_plan_code_items_and_format() {
        let command = recover(&[
            "candor",
            "recover",
            "restore",
            "--plan",
            "p",
            "--confirm",
            "c",
            "--item",
            "2",
            "--item",
            "5",
            "--dry-run",
            "--format",
            "markdown",
        ]);
        let RecoverCommand::Restore(restore) = command else {
            panic!("not a restore");
        };

        assert_eq!(restore.items, Some(vec![2, 5]));
        assert!(restore.dry_run);
        assert_eq!(restore.format, ReportFormat::Markdown);
    } // End of fn restore_reads_plan_code_items_and_format.

    #[test]
    fn recycle_bin_plan_needs_a_drive() {
        let without_drive = parse(
            &localizer(),
            ["candor", "recover", "recycle-bin", "--to", "F:\\out"],
        );
        let listing = recover(&["candor", "recover", "recycle-bin"]);

        assert!(without_drive.is_err());
        assert!(matches!(listing, RecoverCommand::RecycleBin(ref bin) if bin.drive.is_none()));
    } // End of fn recycle_bin_plan_needs_a_drive.

    #[test]
    fn undo_and_recover_are_separate_verbs() {
        let undo = parse(&localizer(), ["candor", "recover", "undo"]);

        assert!(undo.is_err());
    } // End of fn undo_and_recover_are_separate_verbs.
} // End of mod tests.
