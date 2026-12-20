//! The Phase 3 command line: startup items, installed software and disk health.
//!
//! ```text
//! candor startup [--json] [--boot-history --allow-admin]
//! candor startup plan (--disable | --enable) --id ID... [--json]
//! candor startup undo [--change N]... [--json]
//! candor startup run --plan ID --confirm CODE [--item N]... [--dry-run] [--allow-admin]
//!                    [--restore-point | --no-restore-point]
//! candor software [--json]
//! candor software plan --id ID... [--json]
//! candor software leftovers [--json]
//! candor software run ...   (as startup run)
//! candor disks [--json]
//! candor disks plan [--json]
//! candor disks run ...      (as startup run)
//! ```
//!
//! Every command also takes `--data-dir DIR`. The listings and plans only read the system
//! (they write Candor's own data folder: saved plans and free-space samples). Only `run`
//! changes anything, and only the confirmed items; no command asks for administrator rights
//! unless `--allow-admin` is given.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};

use crate::care_args::CareCommon;
use crate::i18n::Localizer;

/// Subcommand and argument ids (clap ids, not message ids).
const STARTUP: &str = "startup";
const SOFTWARE: &str = "software";
const DISKS: &str = "disks";
const PLAN: &str = "plan";
const UNDO: &str = "undo";
const RUN: &str = "run";
const LEFTOVERS: &str = "leftovers";
const DATA_DIR: &str = "data-dir";
const JSON: &str = "json";
const BOOT_HISTORY: &str = "boot-history";
const ALLOW_ADMIN: &str = "allow-admin";
const DISABLE: &str = "disable";
const ENABLE: &str = "enable";
const TOGGLE_GROUP: &str = "toggle";
const ID: &str = "id";
const CHANGE: &str = "change";
const PLAN_ID: &str = "plan";
const CONFIRM: &str = "confirm";
const ITEM: &str = "item";
const DRY_RUN: &str = "dry-run";
const RESTORE_POINT: &str = "restore-point";
const NO_RESTORE_POINT: &str = "no-restore-point";

/// Which area a Phase 3 command belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemArea {
    /// `candor startup`.
    Startup,
    /// `candor software`.
    Software,
    /// `candor disks`.
    Disks,
} // End of enum SystemArea.

/// Enable or disable startup items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleChoice {
    /// `--disable`.
    Disable,
    /// `--enable`.
    Enable,
} // End of enum ToggleChoice.

/// The restore-point answer given on `run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestorePointAnswer {
    /// Neither switch was given.
    NotGiven,
    /// `--restore-point`.
    Create,
    /// `--no-restore-point`.
    Skip,
} // End of enum RestorePointAnswer.

/// `candor startup|software|disks` without a subcommand: the read-only listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListArgs {
    /// Shared options.
    pub common: CareCommon,
    /// Print the versioned JSON report instead of text.
    pub json: bool,
    /// `startup` only: also read the boot-time history (needs `--allow-admin`).
    pub boot_history: bool,
    /// Lets the boot-time history start the elevated helper.
    pub allow_admin: bool,
} // End of struct ListArgs.

/// `candor startup plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupPlanArgs {
    /// Shared options.
    pub common: CareCommon,
    /// Disable or enable.
    pub toggle: ToggleChoice,
    /// The startup item ids, as listed.
    pub ids: Vec<String>,
    /// Print the plan as JSON.
    pub json: bool,
} // End of struct StartupPlanArgs.

/// `candor startup undo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupUndoArgs {
    /// Shared options.
    pub common: CareCommon,
    /// The change-record ids to undo; every applied change when `None`.
    pub changes: Option<Vec<i64>>,
    /// Print the plan as JSON.
    pub json: bool,
} // End of struct StartupUndoArgs.

/// `candor software plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwarePlanArgs {
    /// Shared options.
    pub common: CareCommon,
    /// The program ids, as listed.
    pub ids: Vec<String>,
    /// Print the plan as JSON.
    pub json: bool,
} // End of struct SoftwarePlanArgs.

/// `candor software leftovers` and `candor disks plan`: a plan with no selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanOnlyArgs {
    /// Shared options.
    pub common: CareCommon,
    /// Print the plan as JSON.
    pub json: bool,
} // End of struct PlanOnlyArgs.

/// `candor startup|software|disks run`: runs a saved care plan confirmed by its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CareRunArgs {
    /// Shared options.
    pub common: CareCommon,
    /// The area the plan must belong to.
    pub area: SystemArea,
    /// The saved plan's id.
    pub plan_id: String,
    /// The plan code printed with the plan.
    pub confirm: String,
    /// The item ids to run; the pre-selected items when `None`.
    pub items: Option<Vec<u32>>,
    /// Check the confirmation and list what would run, without changing anything.
    pub dry_run: bool,
    /// Lets a selected item that needs administrator rights start the elevated helper.
    pub allow_admin: bool,
    /// The answer to the restore-point offer.
    pub restore_point: RestorePointAnswer,
    /// Print the summary as JSON.
    pub json: bool,
} // End of struct CareRunArgs.

/// A parsed Phase 3 command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemCommand {
    /// `candor startup`.
    StartupList(ListArgs),
    /// `candor startup plan`.
    StartupPlan(StartupPlanArgs),
    /// `candor startup undo`.
    StartupUndo(StartupUndoArgs),
    /// `candor software`.
    SoftwareList(ListArgs),
    /// `candor software plan`.
    SoftwarePlan(SoftwarePlanArgs),
    /// `candor software leftovers`.
    SoftwareLeftovers(PlanOnlyArgs),
    /// `candor disks`.
    DisksReport(ListArgs),
    /// `candor disks plan`.
    DisksPlan(PlanOnlyArgs),
    /// `candor startup|software|disks run`.
    Run(CareRunArgs),
} // End of enum SystemCommand.

impl SystemCommand {
    /// The shared options of any variant.
    #[must_use]
    pub fn common(&self) -> &CareCommon {
        match self {
            Self::StartupList(args) | Self::SoftwareList(args) | Self::DisksReport(args) => {
                &args.common
            }
            Self::StartupPlan(args) => &args.common,
            Self::StartupUndo(args) => &args.common,
            Self::SoftwarePlan(args) => &args.common,
            Self::SoftwareLeftovers(args) | Self::DisksPlan(args) => &args.common,
            Self::Run(args) => &args.common,
        } // End of match self.
    } // End of fn common.
} // End of impl SystemCommand.

/// The Phase 3 subcommands, with every help text from `cli.ftl`.
#[must_use]
pub fn subcommands(localizer: &Localizer) -> Vec<Command> {
    vec![
        startup_command(localizer),
        software_command(localizer),
        disks_command(localizer),
    ]
} // End of fn subcommands.

/// Whether `name` is one of the Phase 3 subcommands.
#[must_use]
pub fn is_system_subcommand(name: &str) -> bool {
    [STARTUP, SOFTWARE, DISKS].contains(&name)
} // End of fn is_system_subcommand.

/// `startup [plan|undo|run]`.
fn startup_command(localizer: &Localizer) -> Command {
    let plan = leaf(localizer, PLAN, "cli-startup-plan-about")
        .arg(flag(DISABLE, localizer.text("cli-arg-disable")))
        .arg(flag(ENABLE, localizer.text("cli-arg-enable")))
        .group(
            ArgGroup::new(TOGGLE_GROUP)
                .args([DISABLE, ENABLE])
                .required(true),
        )
        .arg(id_arg(localizer, "cli-arg-startup-id"));
    let undo = leaf(localizer, UNDO, "cli-startup-undo-about").arg(
        Arg::new(CHANGE)
            .long(CHANGE)
            .value_name("N")
            .action(ArgAction::Append)
            .value_parser(value_parser!(i64).range(1..))
            .help(localizer.text("cli-arg-change")),
    );
    let listing = area(localizer, STARTUP, "cli-startup-about")
        .arg(flag(BOOT_HISTORY, localizer.text("cli-arg-boot-history")))
        .arg(flag(ALLOW_ADMIN, localizer.text("cli-arg-allow-admin-boot")).requires(BOOT_HISTORY));

    listing.subcommands([plan, undo, run_command(localizer)])
} // End of fn startup_command.

/// `software [plan|leftovers|run]`.
fn software_command(localizer: &Localizer) -> Command {
    let plan = leaf(localizer, PLAN, "cli-software-plan-about")
        .arg(id_arg(localizer, "cli-arg-program-id"));
    let leftovers = leaf(localizer, LEFTOVERS, "cli-software-leftovers-about");

    area(localizer, SOFTWARE, "cli-software-about").subcommands([
        plan,
        leftovers,
        run_command(localizer),
    ])
} // End of fn software_command.

/// `disks [plan|run]`.
fn disks_command(localizer: &Localizer) -> Command {
    let plan = leaf(localizer, PLAN, "cli-disks-plan-about");

    area(localizer, DISKS, "cli-disks-about").subcommands([plan, run_command(localizer)])
} // End of fn disks_command.

/// An area command: runnable alone (the listing) or with a subcommand.
fn area(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    leaf(localizer, name, about)
        .subcommand_required(false)
        .args_conflicts_with_subcommands(true)
} // End of fn area.

/// `run --plan ID --confirm CODE ...`.
fn run_command(localizer: &Localizer) -> Command {
    leaf(localizer, RUN, "cli-system-run-about")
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
                .help(localizer.text("cli-arg-item")),
        )
        .arg(flag(DRY_RUN, localizer.text("cli-arg-dry-run")))
        .arg(flag(ALLOW_ADMIN, localizer.text("cli-arg-allow-admin")))
        .arg(flag(RESTORE_POINT, localizer.text("cli-arg-restore-point")))
        .arg(
            flag(NO_RESTORE_POINT, localizer.text("cli-arg-no-restore-point"))
                .conflicts_with(RESTORE_POINT),
        )
} // End of fn run_command.

/// A runnable command with `--data-dir` and `--json`.
fn leaf(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(localizer.text(about))
        .arg(
            Arg::new(DATA_DIR)
                .long(DATA_DIR)
                .value_name("DIR")
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-data-dir")),
        )
        .arg(flag(JSON, localizer.text("cli-arg-json")))
} // End of fn leaf.

/// `--id ID`, repeatable and required.
fn id_arg(localizer: &Localizer, help: &'static str) -> Arg {
    Arg::new(ID)
        .long(ID)
        .value_name("ID")
        .action(ArgAction::Append)
        .required(true)
        .help(localizer.text(help))
} // End of fn id_arg.

/// A `--name` switch with no value.
fn flag(id: &'static str, help: String) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
} // End of fn flag.

/// Turns the matches of a Phase 3 subcommand `name` into a [`SystemCommand`].
///
/// # Errors
///
/// A clap `MissingSubcommand` error when `name` is not a Phase 3 subcommand.
pub fn system_command(name: &str, matches: &ArgMatches) -> Result<SystemCommand, clap::Error> {
    let nested: Option<(&str, &ArgMatches)> = matches.subcommand();
    let command: Option<SystemCommand> = match (name, nested) {
        (STARTUP, None) => Some(SystemCommand::StartupList(list_args(matches))),
        (STARTUP, Some((PLAN, plan))) => Some(SystemCommand::StartupPlan(startup_plan(plan))),
        (STARTUP, Some((UNDO, undo))) => Some(SystemCommand::StartupUndo(startup_undo(undo))),
        (STARTUP, Some((RUN, run))) => Some(SystemCommand::Run(run_args(run, SystemArea::Startup))),
        (SOFTWARE, None) => Some(SystemCommand::SoftwareList(list_args(matches))),
        (SOFTWARE, Some((PLAN, plan))) => Some(SystemCommand::SoftwarePlan(SoftwarePlanArgs {
            common: common_of(plan),
            ids: ids_of(plan),
            json: plan.get_flag(JSON),
        })),
        (SOFTWARE, Some((LEFTOVERS, leftovers))) => {
            Some(SystemCommand::SoftwareLeftovers(plan_only(leftovers)))
        }
        (SOFTWARE, Some((RUN, run))) => {
            Some(SystemCommand::Run(run_args(run, SystemArea::Software)))
        }
        (DISKS, None) => Some(SystemCommand::DisksReport(list_args(matches))),
        (DISKS, Some((PLAN, plan))) => Some(SystemCommand::DisksPlan(plan_only(plan))),
        (DISKS, Some((RUN, run))) => Some(SystemCommand::Run(run_args(run, SystemArea::Disks))),
        _ => None,
    }; // End of match name.

    command.ok_or_else(|| clap::Error::new(ErrorKind::MissingSubcommand))
} // End of fn system_command.

/// Reads a listing.
fn list_args(matches: &ArgMatches) -> ListArgs {
    ListArgs {
        common: common_of(matches),
        json: matches.get_flag(JSON),
        boot_history: switch_of(matches, BOOT_HISTORY),
        allow_admin: switch_of(matches, ALLOW_ADMIN),
    }
} // End of fn list_args.

/// Reads `startup plan`.
fn startup_plan(matches: &ArgMatches) -> StartupPlanArgs {
    let is_enable = matches.get_flag(ENABLE);
    let toggle: ToggleChoice = if is_enable {
        ToggleChoice::Enable
    } else {
        ToggleChoice::Disable
    }; // End of if is_enable.

    StartupPlanArgs {
        common: common_of(matches),
        toggle,
        ids: ids_of(matches),
        json: matches.get_flag(JSON),
    }
} // End of fn startup_plan.

/// Reads `startup undo`.
fn startup_undo(matches: &ArgMatches) -> StartupUndoArgs {
    let changes: Option<Vec<i64>> = matches
        .get_many::<i64>(CHANGE)
        .map(|changes| changes.copied().collect());

    StartupUndoArgs {
        common: common_of(matches),
        changes,
        json: matches.get_flag(JSON),
    }
} // End of fn startup_undo.

/// Reads `software leftovers` or `disks plan`.
fn plan_only(matches: &ArgMatches) -> PlanOnlyArgs {
    PlanOnlyArgs {
        common: common_of(matches),
        json: matches.get_flag(JSON),
    }
} // End of fn plan_only.

/// Reads `run`.
fn run_args(matches: &ArgMatches, area: SystemArea) -> CareRunArgs {
    let items: Option<Vec<u32>> = matches
        .get_many::<u32>(ITEM)
        .map(|items| items.copied().collect());

    CareRunArgs {
        common: common_of(matches),
        area,
        plan_id: matches
            .get_one::<String>(PLAN_ID)
            .cloned()
            .unwrap_or_default(),
        confirm: matches
            .get_one::<String>(CONFIRM)
            .cloned()
            .unwrap_or_default(),
        items,
        dry_run: matches.get_flag(DRY_RUN),
        allow_admin: matches.get_flag(ALLOW_ADMIN),
        restore_point: restore_point_of(matches),
        json: matches.get_flag(JSON),
    }
} // End of fn run_args.

/// `--restore-point`, `--no-restore-point` or neither.
fn restore_point_of(matches: &ArgMatches) -> RestorePointAnswer {
    let wants = matches.get_flag(RESTORE_POINT);
    let declines = matches.get_flag(NO_RESTORE_POINT);

    match (wants, declines) {
        (true, _) => RestorePointAnswer::Create,
        (false, true) => RestorePointAnswer::Skip,
        (false, false) => RestorePointAnswer::NotGiven,
    } // End of match wants.
} // End of fn restore_point_of.

/// A switch that only some listings define (`try_`: clap's plain getter panics on an
/// undefined id).
fn switch_of(matches: &ArgMatches, id: &str) -> bool {
    matches.try_get_one::<bool>(id).ok().flatten() == Some(&true)
} // End of fn switch_of.

/// The `--id` values.
fn ids_of(matches: &ArgMatches) -> Vec<String> {
    matches
        .get_many::<String>(ID)
        .map(|ids| ids.cloned().collect())
        .unwrap_or_default()
} // End of fn ids_of.

/// `--data-dir`.
fn common_of(matches: &ArgMatches) -> CareCommon {
    CareCommon {
        data_dir: matches.get_one::<OsString>(DATA_DIR).map(PathBuf::from),
    }
} // End of fn common_of.
