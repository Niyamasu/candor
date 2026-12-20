//! The Phase 2 command line: cleaning, undo, quarantine purge, history, reports, exclusions
//! and the audit check.
//!
//! ```text
//! candor clean plan [--rules FILE] [--rule ID]... [--json | --markdown | --html]
//! candor clean --scheduled --plan-only --rule ID... [--rules FILE]
//! candor clean run --plan ID --confirm HASH [--item N]... [--dry-run] [--allow-admin]
//!                  [--json | --markdown | --html]
//! candor undo list [--volume ROOT]...
//! candor undo show SESSION [--volume ROOT]...
//! candor undo restore SESSION [--item N]... [--volume ROOT]... [--dry-run]
//! candor undo recover SESSION (--resume | --roll-back) [--volume ROOT]...
//! candor quarantine purge SESSION [--item N]... [--volume ROOT]... [--confirm HASH]
//! candor history [--kind KIND] [--json]
//! candor report ID [--json | --markdown | --html]
//! candor exclude list | add (--path P [--exact] | --rule ID) | remove (--path P | --rule ID)
//! candor audit verify [--json]
//! ```
//!
//! Every subcommand also takes `--data-dir DIR` (default `%LOCALAPPDATA%\Candor`). None of them
//! asks for administrator rights; only `clean run --allow-admin` lets a selected Advanced item
//! start the elevated helper, after its reason is printed. `clean --scheduled --plan-only` is
//! what the scheduled-cleaning task runs: it only prepares a plan of the listed Safe rules for
//! the user to confirm later with `clean run`.

use std::ffi::OsString;
use std::path::PathBuf;

use candor_core::history::HistoryKind;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};

use crate::i18n::Localizer;

/// Subcommand and argument ids (clap ids, not message ids).
const CLEAN: &str = "clean";
const PLAN: &str = "plan";
const RUN: &str = "run";
const UNDO: &str = "undo";
const LIST: &str = "list";
const SHOW: &str = "show";
const RESTORE: &str = "restore";
const RECOVER: &str = "recover";
const RESUME: &str = "resume";
const ROLL_BACK: &str = "roll-back";
const DIRECTION_GROUP: &str = "direction";
const QUARANTINE: &str = "quarantine";
const PURGE: &str = "purge";
const HISTORY: &str = "history";
const REPORT: &str = "report";
const EXCLUDE: &str = "exclude";
const ADD: &str = "add";
const REMOVE: &str = "remove";
const AUDIT: &str = "audit";
const VERIFY: &str = "verify";
const DATA_DIR: &str = "data-dir";
const RULES: &str = "rules";
const RULE: &str = "rule";
const JSON: &str = "json";
const MARKDOWN: &str = "markdown";
const HTML: &str = "html";
const SCHEDULED: &str = "scheduled";
const PLAN_ONLY: &str = "plan-only";
const PLAN_ID: &str = "plan";
const CONFIRM: &str = "confirm";
const ITEM: &str = "item";
const DRY_RUN: &str = "dry-run";
const ALLOW_ADMIN: &str = "allow-admin";
const VOLUME: &str = "volume";
const SESSION: &str = "session";
const KIND: &str = "kind";
const ID: &str = "id";
const PATH: &str = "path";
const EXACT: &str = "exact";
const TARGET_GROUP: &str = "target";

/// The history kinds accepted by `--kind`, as typed.
const KIND_NAMES: [&str; 6] = [
    "scan",
    "scheduled-scan",
    "cleanup",
    "restore",
    "purge",
    "recovery",
];

/// How a Phase 2 result is written to standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// Plain text for people.
    Text,
    /// The versioned JSON report.
    Json,
    /// The Markdown report.
    Markdown,
    /// The self-contained HTML report (no script, no external URL).
    Html,
} // End of enum ReportFormat.

/// Options every Phase 2 subcommand takes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CareCommon {
    /// `--data-dir`: Candor's data folder instead of `%LOCALAPPDATA%\Candor`.
    pub data_dir: Option<PathBuf>,
} // End of struct CareCommon.

/// `candor clean plan`: the dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanPlanArgs {
    /// Shared options.
    pub common: CareCommon,
    /// A rule file instead of the built-in `windows-core.toml`.
    pub rules_file: Option<PathBuf>,
    /// Only these rule ids (all rules when empty).
    pub rule_ids: Vec<String>,
    /// Text, JSON, Markdown or HTML.
    pub format: ReportFormat,
    /// `clean --scheduled --plan-only`: the scheduled-cleaning task's run; every listed rule
    /// must be Safe, at least one is required, and only a plan is prepared.
    pub scheduled: bool,
} // End of struct CleanPlanArgs.

/// `candor clean run`: runs a saved plan confirmed by its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanRunArgs {
    /// Shared options.
    pub common: CareCommon,
    /// The saved plan's id.
    pub plan_id: String,
    /// The plan code (hash) printed by `clean plan`.
    pub confirm: String,
    /// The item ids to run; the pre-selected items when `None`.
    pub items: Option<Vec<u32>>,
    /// Check the confirmation and list what would run, without changing anything.
    pub dry_run: bool,
    /// Lets a selected item that needs administrator rights start the elevated helper.
    pub allow_admin: bool,
    /// Text, JSON or Markdown.
    pub format: ReportFormat,
} // End of struct CleanRunArgs.

/// A quarantine session and where to look for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionArgs {
    /// Shared options.
    pub common: CareCommon,
    /// The session (operation) id.
    pub session: String,
    /// Volume roots to search besides those in history.
    pub volumes: Vec<PathBuf>,
    /// Only these items (all stored items when `None`).
    pub items: Option<Vec<u32>>,
} // End of struct SessionArgs.

/// `candor undo list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoListArgs {
    /// Shared options.
    pub common: CareCommon,
    /// Volume roots to search besides those in history.
    pub volumes: Vec<PathBuf>,
} // End of struct UndoListArgs.

/// `candor undo restore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRestoreArgs {
    /// The session and items.
    pub session: SessionArgs,
    /// List what would be restored without changing anything.
    pub dry_run: bool,
} // End of struct UndoRestoreArgs.

/// Which way `candor undo recover` takes an unfinished session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverDirection {
    /// Finish the steps the interrupted run started, then close the session.
    Resume,
    /// Put every moved item back, then close the session as rolled back.
    RollBack,
} // End of enum RecoverDirection.

/// `candor undo recover`: resume or roll back a session a crash left unfinished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRecoverArgs {
    /// The session.
    pub session: SessionArgs,
    /// Resume or roll back.
    pub direction: RecoverDirection,
} // End of struct UndoRecoverArgs.

/// `candor quarantine purge`: without `--confirm` it only shows the purge plan and its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeArgs {
    /// The session and items.
    pub session: SessionArgs,
    /// The purge code printed by the dry run; deletion happens only with it.
    pub confirm: Option<String>,
} // End of struct PurgeArgs.

/// `candor history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryArgs {
    /// Shared options.
    pub common: CareCommon,
    /// Only records of this kind.
    pub kind: Option<HistoryKind>,
    /// Text or JSON.
    pub format: ReportFormat,
} // End of struct HistoryArgs.

/// `candor report`: prints a saved report of a history record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportArgs {
    /// Shared options.
    pub common: CareCommon,
    /// The history record id.
    pub id: i64,
    /// JSON or Markdown (text means Markdown).
    pub format: ReportFormat,
} // End of struct ReportArgs.

/// What `candor exclude` changes or shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExcludeAction {
    /// Show the list.
    List,
    /// Add a path (`exact`: only this path, else its subtree too).
    AddPath {
        /// The path.
        path: PathBuf,
        /// Only the path itself.
        exact: bool,
    },
    /// Add a rule id.
    AddRule {
        /// The rule id.
        id: String,
    },
    /// Remove a path entry.
    RemovePath {
        /// The path.
        path: PathBuf,
    },
    /// Remove a rule entry.
    RemoveRule {
        /// The rule id.
        id: String,
    },
} // End of enum ExcludeAction.

/// `candor exclude`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludeArgs {
    /// Shared options.
    pub common: CareCommon,
    /// What to do.
    pub action: ExcludeAction,
} // End of struct ExcludeArgs.

/// `candor audit verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArgs {
    /// Shared options.
    pub common: CareCommon,
    /// Text or JSON.
    pub format: ReportFormat,
} // End of struct AuditArgs.

/// A parsed Phase 2 command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CareCommand {
    /// `clean plan`.
    CleanPlan(CleanPlanArgs),
    /// `clean run`.
    CleanRun(CleanRunArgs),
    /// `undo list`.
    UndoList(UndoListArgs),
    /// `undo show`.
    UndoShow(SessionArgs),
    /// `undo restore`.
    UndoRestore(UndoRestoreArgs),
    /// `undo recover`.
    UndoRecover(UndoRecoverArgs),
    /// `quarantine purge`.
    Purge(PurgeArgs),
    /// `history`.
    History(HistoryArgs),
    /// `report`.
    Report(ReportArgs),
    /// `exclude ...`.
    Exclude(ExcludeArgs),
    /// `audit verify`.
    AuditVerify(AuditArgs),
} // End of enum CareCommand.

impl CareCommand {
    /// The shared options of any variant.
    #[must_use]
    pub fn common(&self) -> &CareCommon {
        match self {
            Self::CleanPlan(args) => &args.common,
            Self::CleanRun(args) => &args.common,
            Self::UndoList(args) => &args.common,
            Self::UndoShow(args) => &args.common,
            Self::UndoRestore(args) => &args.session.common,
            Self::UndoRecover(args) => &args.session.common,
            Self::Purge(args) => &args.session.common,
            Self::History(args) => &args.common,
            Self::Report(args) => &args.common,
            Self::Exclude(args) => &args.common,
            Self::AuditVerify(args) => &args.common,
        } // End of match self.
    } // End of fn common.
} // End of impl CareCommand.

/// The Phase 2 subcommands, with every help text from `cli.ftl`.
#[must_use]
pub fn subcommands(localizer: &Localizer) -> Vec<Command> {
    vec![
        clean_command(localizer),
        undo_command(localizer),
        quarantine_command(localizer),
        history_command(localizer),
        report_command(localizer),
        exclude_command(localizer),
        audit_command(localizer),
    ]
} // End of fn subcommands.

/// Whether `name` is one of the Phase 2 subcommands.
#[must_use]
pub fn is_care_subcommand(name: &str) -> bool {
    [CLEAN, UNDO, QUARANTINE, HISTORY, REPORT, EXCLUDE, AUDIT].contains(&name)
} // End of fn is_care_subcommand.

/// `clean plan|run`.
fn clean_command(localizer: &Localizer) -> Command {
    let plan = rule_args(leaf(localizer, PLAN, "cli-clean-plan-about"), localizer)
        .args(html_report_format_args(localizer));
    let run = leaf(localizer, RUN, "cli-clean-run-about")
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
                .value_name("HASH")
                .required(true)
                .help(localizer.text("cli-arg-confirm")),
        )
        .arg(item_arg(localizer))
        .arg(flag(DRY_RUN, localizer.text("cli-arg-dry-run")))
        .arg(flag(ALLOW_ADMIN, localizer.text("cli-arg-allow-admin")))
        .args(html_report_format_args(localizer));
    let scheduled_form = rule_args(leaf(localizer, CLEAN, "cli-clean-about"), localizer)
        .arg(flag(SCHEDULED, localizer.text("cli-arg-scheduled")).requires(PLAN_ONLY))
        .arg(flag(PLAN_ONLY, localizer.text("cli-arg-plan-only")).requires(SCHEDULED))
        .args_conflicts_with_subcommands(true)
        .arg_required_else_help(true);

    scheduled_form.subcommands([plan, run])
} // End of fn clean_command.

/// `--rules FILE` and repeatable `--rule ID`.
fn rule_args(command: Command, localizer: &Localizer) -> Command {
    command
        .arg(
            Arg::new(RULES)
                .long(RULES)
                .value_name("FILE")
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-rules")),
        )
        .arg(
            Arg::new(RULE)
                .long(RULE)
                .value_name("ID")
                .action(ArgAction::Append)
                .help(localizer.text("cli-arg-rule")),
        )
} // End of fn rule_args.

/// `undo list|show|restore`.
fn undo_command(localizer: &Localizer) -> Command {
    let list = leaf(localizer, LIST, "cli-undo-list-about").arg(volume_arg(localizer));
    let show = session_leaf(localizer, SHOW, "cli-undo-show-about");
    let restore = session_leaf(localizer, RESTORE, "cli-undo-restore-about")
        .arg(item_arg(localizer))
        .arg(flag(DRY_RUN, localizer.text("cli-arg-dry-run")));
    let recover = session_leaf(localizer, RECOVER, "cli-undo-recover-about")
        .arg(flag(RESUME, localizer.text("cli-arg-resume")))
        .arg(flag(ROLL_BACK, localizer.text("cli-arg-roll-back")))
        .group(
            ArgGroup::new(DIRECTION_GROUP)
                .args([RESUME, ROLL_BACK])
                .required(true)
                .multiple(false),
        );

    group(
        localizer,
        UNDO,
        "cli-undo-about",
        vec![list, show, restore, recover],
    )
} // End of fn undo_command.

/// `quarantine purge`.
fn quarantine_command(localizer: &Localizer) -> Command {
    let purge = session_leaf(localizer, PURGE, "cli-quarantine-purge-about")
        .arg(item_arg(localizer))
        .arg(
            Arg::new(CONFIRM)
                .long(CONFIRM)
                .value_name("HASH")
                .help(localizer.text("cli-arg-purge-confirm")),
        );

    group(localizer, QUARANTINE, "cli-quarantine-about", vec![purge])
} // End of fn quarantine_command.

/// `history`.
fn history_command(localizer: &Localizer) -> Command {
    leaf(localizer, HISTORY, "cli-history-about")
        .arg(
            Arg::new(KIND)
                .long(KIND)
                .value_name("KIND")
                .value_parser(KIND_NAMES)
                .help(localizer.text("cli-arg-kind")),
        )
        .arg(flag(JSON, localizer.text("cli-arg-json")))
} // End of fn history_command.

/// `report`.
fn report_command(localizer: &Localizer) -> Command {
    leaf(localizer, REPORT, "cli-report-about")
        .arg(
            Arg::new(ID)
                .value_name("ID")
                .required(true)
                .value_parser(value_parser!(i64).range(1..))
                .help(localizer.text("cli-arg-history-id")),
        )
        .args(html_report_format_args(localizer))
} // End of fn report_command.

/// `exclude list|add|remove`.
fn exclude_command(localizer: &Localizer) -> Command {
    let list = leaf(localizer, LIST, "cli-exclude-list-about");
    let add = target_args(leaf(localizer, ADD, "cli-exclude-add-about"), localizer)
        .arg(flag(EXACT, localizer.text("cli-arg-exact")).requires(PATH));
    let remove = target_args(
        leaf(localizer, REMOVE, "cli-exclude-remove-about"),
        localizer,
    );

    group(
        localizer,
        EXCLUDE,
        "cli-exclude-about",
        vec![list, add, remove],
    )
} // End of fn exclude_command.

/// `audit verify`.
fn audit_command(localizer: &Localizer) -> Command {
    let verify = leaf(localizer, VERIFY, "cli-audit-verify-about")
        .arg(flag(JSON, localizer.text("cli-arg-json")));

    group(localizer, AUDIT, "cli-audit-about", vec![verify])
} // End of fn audit_command.

/// A command with subcommands.
fn group(
    localizer: &Localizer,
    name: &'static str,
    about: &'static str,
    children: Vec<Command>,
) -> Command {
    Command::new(name)
        .about(localizer.text(about))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommands(children)
} // End of fn group.

/// A runnable command with `--data-dir`.
fn leaf(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(localizer.text(about)).arg(
        Arg::new(DATA_DIR)
            .long(DATA_DIR)
            .value_name("DIR")
            .value_parser(value_parser!(OsString))
            .help(localizer.text("cli-arg-data-dir")),
    )
} // End of fn leaf.

/// A runnable command taking a session id and `--volume`.
fn session_leaf(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    leaf(localizer, name, about)
        .arg(
            Arg::new(SESSION)
                .value_name("SESSION")
                .required(true)
                .help(localizer.text("cli-arg-session")),
        )
        .arg(volume_arg(localizer))
} // End of fn session_leaf.

/// `--path P | --rule ID` (exactly one).
fn target_args(command: Command, localizer: &Localizer) -> Command {
    command
        .arg(
            Arg::new(PATH)
                .long(PATH)
                .value_name("PATH")
                .value_parser(value_parser!(OsString))
                .help(localizer.text("cli-arg-path")),
        )
        .arg(
            Arg::new(RULE)
                .long(RULE)
                .value_name("ID")
                .help(localizer.text("cli-arg-exclude-rule")),
        )
        .group(
            ArgGroup::new(TARGET_GROUP)
                .args([PATH, RULE])
                .required(true),
        )
} // End of fn target_args.

/// `--item N`, repeatable.
fn item_arg(localizer: &Localizer) -> Arg {
    Arg::new(ITEM)
        .long(ITEM)
        .value_name("N")
        .action(ArgAction::Append)
        .value_parser(value_parser!(u32))
        .help(localizer.text("cli-arg-item"))
} // End of fn item_arg.

/// `--volume ROOT`, repeatable.
fn volume_arg(localizer: &Localizer) -> Arg {
    Arg::new(VOLUME)
        .long(VOLUME)
        .value_name("ROOT")
        .action(ArgAction::Append)
        .value_parser(value_parser!(OsString))
        .help(localizer.text("cli-arg-volume"))
} // End of fn volume_arg.

/// `--json`, `--markdown` and `--html` (at most one).
fn html_report_format_args(localizer: &Localizer) -> [Arg; 3] {
    [
        flag(JSON, localizer.text("cli-arg-json")).conflicts_with_all([MARKDOWN, HTML]),
        flag(MARKDOWN, localizer.text("cli-arg-markdown")).conflicts_with(HTML),
        flag(HTML, localizer.text("cli-arg-html")),
    ]
} // End of fn html_report_format_args.

/// A `--name` switch with no value.
fn flag(id: &'static str, help: String) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
} // End of fn flag.

/// Turns the matches of a Phase 2 subcommand `name` into a [`CareCommand`].
///
/// # Errors
///
/// A clap `MissingSubcommand` error when `name` is not a Phase 2 subcommand or a required
/// nested subcommand is absent (clap refuses those first).
pub fn care_command(name: &str, matches: &ArgMatches) -> Result<CareCommand, clap::Error> {
    let nested: Option<(&str, &ArgMatches)> = matches.subcommand();
    let command: Option<CareCommand> = match (name, nested) {
        (CLEAN, Some((PLAN, plan))) => Some(CareCommand::CleanPlan(clean_plan_args(plan))),
        (CLEAN, Some((RUN, run))) => Some(CareCommand::CleanRun(clean_run_args(run))),
        (CLEAN, None) if is_scheduled(matches) => {
            Some(CareCommand::CleanPlan(clean_plan_args(matches)))
        }
        (UNDO, Some((LIST, list))) => Some(CareCommand::UndoList(UndoListArgs {
            common: common_of(list),
            volumes: paths_of(list, VOLUME),
        })),
        (UNDO, Some((SHOW, show))) => Some(CareCommand::UndoShow(session_args(show))),
        (UNDO, Some((RESTORE, restore))) => Some(CareCommand::UndoRestore(UndoRestoreArgs {
            session: session_args(restore),
            dry_run: restore.get_flag(DRY_RUN),
        })),
        (UNDO, Some((RECOVER, recover))) => Some(CareCommand::UndoRecover(UndoRecoverArgs {
            session: session_args(recover),
            direction: direction_of(recover),
        })),
        (QUARANTINE, Some((PURGE, purge))) => Some(CareCommand::Purge(PurgeArgs {
            session: session_args(purge),
            confirm: purge.get_one::<String>(CONFIRM).cloned(),
        })),
        (HISTORY, _) => Some(CareCommand::History(history_args(matches))),
        (REPORT, _) => Some(CareCommand::Report(ReportArgs {
            common: common_of(matches),
            id: matches.get_one::<i64>(ID).copied().unwrap_or_default(),
            format: report_format_of(matches),
        })),
        (EXCLUDE, Some((action_name, action))) => exclude_args(action_name, action),
        (AUDIT, Some((VERIFY, verify))) => Some(CareCommand::AuditVerify(AuditArgs {
            common: common_of(verify),
            format: report_format_of(verify),
        })),
        _ => None,
    }; // End of match name.

    command.ok_or_else(|| clap::Error::new(ErrorKind::MissingSubcommand))
} // End of fn care_command.

/// Reads `clean plan`.
fn clean_plan_args(matches: &ArgMatches) -> CleanPlanArgs {
    let rule_ids: Vec<String> = matches
        .get_many::<String>(RULE)
        .map(|ids| ids.cloned().collect())
        .unwrap_or_default();

    CleanPlanArgs {
        common: common_of(matches),
        rules_file: matches.get_one::<OsString>(RULES).map(PathBuf::from),
        rule_ids,
        format: report_format_of(matches),
        scheduled: is_scheduled(matches),
    }
} // End of fn clean_plan_args.

/// True for `clean --scheduled --plan-only` (clap requires the two together).
fn is_scheduled(matches: &ArgMatches) -> bool {
    matches.try_get_one::<bool>(SCHEDULED).ok().flatten() == Some(&true)
} // End of fn is_scheduled.

/// Reads `clean run`.
fn clean_run_args(matches: &ArgMatches) -> CleanRunArgs {
    CleanRunArgs {
        common: common_of(matches),
        plan_id: matches
            .get_one::<String>(PLAN_ID)
            .cloned()
            .unwrap_or_default(),
        confirm: matches
            .get_one::<String>(CONFIRM)
            .cloned()
            .unwrap_or_default(),
        items: items_of(matches),
        dry_run: matches.get_flag(DRY_RUN),
        allow_admin: matches.get_flag(ALLOW_ADMIN),
        format: report_format_of(matches),
    }
} // End of fn clean_run_args.

/// Reads a session subcommand.
fn session_args(matches: &ArgMatches) -> SessionArgs {
    SessionArgs {
        common: common_of(matches),
        session: matches
            .get_one::<String>(SESSION)
            .cloned()
            .unwrap_or_default(),
        volumes: paths_of(matches, VOLUME),
        items: items_of(matches),
    }
} // End of fn session_args.

/// Reads `history`.
fn history_args(matches: &ArgMatches) -> HistoryArgs {
    let kind: Option<HistoryKind> = matches
        .get_one::<String>(KIND)
        .and_then(|name| kind_of(name));

    HistoryArgs {
        common: common_of(matches),
        kind,
        format: report_format_of(matches),
    }
} // End of fn history_args.

/// Reads `exclude list|add|remove`.
fn exclude_args(action_name: &str, matches: &ArgMatches) -> Option<CareCommand> {
    let path: Option<PathBuf> = matches
        .try_get_one::<OsString>(PATH)
        .ok()
        .flatten()
        .map(PathBuf::from);
    let rule: Option<String> = matches.try_get_one::<String>(RULE).ok().flatten().cloned();
    let exact: bool = matches.try_get_one::<bool>(EXACT).ok().flatten() == Some(&true);
    // `--exact` only qualifies a path; with a rule it is a usage mistake (no action).
    let action: Option<ExcludeAction> = match (action_name, path, rule, exact) {
        (LIST, _, _, _) => Some(ExcludeAction::List),
        (ADD, Some(path), _, _) => Some(ExcludeAction::AddPath { path, exact }),
        (ADD, None, Some(id), false) => Some(ExcludeAction::AddRule { id }),
        (REMOVE, Some(path), _, _) => Some(ExcludeAction::RemovePath { path }),
        (REMOVE, None, Some(id), _) => Some(ExcludeAction::RemoveRule { id }),
        _ => None,
    }; // End of match action_name.

    action.map(|action| {
        CareCommand::Exclude(ExcludeArgs {
            common: common_of(matches),
            action,
        })
    })
} // End of fn exclude_args.

/// `--resume` or `--roll-back` (clap's group makes exactly one of them present).
fn direction_of(matches: &ArgMatches) -> RecoverDirection {
    let is_resume = matches.get_flag(RESUME);

    if is_resume {
        RecoverDirection::Resume
    } else {
        RecoverDirection::RollBack
    } // End of if is_resume.
} // End of fn direction_of.

/// The history kind named `name`.
fn kind_of(name: &str) -> Option<HistoryKind> {
    match name {
        "scan" => Some(HistoryKind::Scan),
        "scheduled-scan" => Some(HistoryKind::ScheduledScan),
        "cleanup" => Some(HistoryKind::Cleanup),
        "restore" => Some(HistoryKind::Restore),
        "purge" => Some(HistoryKind::Purge),
        "recovery" => Some(HistoryKind::Recovery),
        _ => None,
    } // End of match name.
} // End of fn kind_of.

/// `--data-dir`.
fn common_of(matches: &ArgMatches) -> CareCommon {
    CareCommon {
        data_dir: matches.get_one::<OsString>(DATA_DIR).map(PathBuf::from),
    }
} // End of fn common_of.

/// The `--item` values, `None` when none was given.
fn items_of(matches: &ArgMatches) -> Option<Vec<u32>> {
    // `try_`: `undo show` has no `--item` argument, and clap's plain getters panic on that.
    matches
        .try_get_many::<u32>(ITEM)
        .ok()
        .flatten()
        .map(|items| items.copied().collect())
} // End of fn items_of.

/// The values of a repeatable path option.
fn paths_of(matches: &ArgMatches, id: &str) -> Vec<PathBuf> {
    matches
        .get_many::<OsString>(id)
        .map(|values| values.map(PathBuf::from).collect())
        .unwrap_or_default()
} // End of fn paths_of.

/// `--json`, `--markdown` or text.
fn report_format_of(matches: &ArgMatches) -> ReportFormat {
    let wants_json: bool = matches.try_get_one::<bool>(JSON).ok().flatten() == Some(&true);
    let wants_markdown: bool = matches.try_get_one::<bool>(MARKDOWN).ok().flatten() == Some(&true);
    let wants_html: bool = matches.try_get_one::<bool>(HTML).ok().flatten() == Some(&true);

    if wants_json {
        ReportFormat::Json
    } else if wants_markdown {
        ReportFormat::Markdown
    } else if wants_html {
        ReportFormat::Html
    } else {
        ReportFormat::Text
    } // End of if wants_json.
} // End of fn report_format_of.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Invocation, parse};

    fn care(line: &[&str]) -> Result<CareCommand, clap::Error> {
        let localizer = Localizer::en_us().unwrap();

        match parse(&localizer, line)? {
            Invocation::Care(command) => Ok(command),
            Invocation::Scan(_)
            | Invocation::Resources(_)
            | Invocation::System(_)
            | Invocation::Recover(_)
            | Invocation::Schedule(_)
            | Invocation::Privacy(_) => {
                panic!("not a care command")
            }
        } // End of match parse.
    } // End of fn care.

    #[test]
    fn clean_run_needs_the_plan_and_its_code_and_defaults_to_no_admin() {
        let command = care(&["candor", "clean", "run", "--plan", "p", "--confirm", "ab"]).unwrap();
        let CareCommand::CleanRun(run) = command else {
            panic!("clean run expected");
        }; // End of let-else run.

        assert!(!run.allow_admin && !run.dry_run);
        assert_eq!(run.items, None);
        assert!(care(&["candor", "clean", "run", "--plan", "p"]).is_err());
        assert!(care(&["candor", "clean", "run", "--confirm", "ab"]).is_err());
    } // End of fn clean_run_needs_the_plan_and_its_code_and_defaults_to_no_admin.

    #[test]
    fn every_command_parses_with_its_options() {
        let plan = care(&[
            "candor",
            "clean",
            "plan",
            "--rule",
            "a",
            "--rule",
            "b",
            "--markdown",
        ]);
        let restore = care(&[
            "candor",
            "undo",
            "restore",
            "s1",
            "--item",
            "2",
            "--dry-run",
        ]);
        let purge = care(&["candor", "quarantine", "purge", "s1", "--confirm", "ff"]);
        let history = care(&["candor", "history", "--kind", "cleanup", "--json"]);
        let exclude = care(&["candor", "exclude", "add", "--path", r"D:\x", "--exact"]);

        assert!(
            matches!(plan, Ok(CareCommand::CleanPlan(args)) if args.rule_ids.len() == 2 && args.format == ReportFormat::Markdown)
        );
        assert!(
            matches!(restore, Ok(CareCommand::UndoRestore(args)) if args.dry_run && args.session.items == Some(vec![2]))
        );
        assert!(
            matches!(purge, Ok(CareCommand::Purge(args)) if args.confirm.as_deref() == Some("ff"))
        );
        assert!(
            matches!(history, Ok(CareCommand::History(args)) if args.kind == Some(HistoryKind::Cleanup))
        );
        assert!(
            matches!(exclude, Ok(CareCommand::Exclude(args)) if args.action == ExcludeAction::AddPath { path: PathBuf::from(r"D:\x"), exact: true })
        );
        assert!(care(&["candor", "undo", "show", "s1"]).is_ok());
        assert!(care(&["candor", "audit", "verify"]).is_ok());
        assert!(care(&["candor", "report", "3", "--json"]).is_ok());
    } // End of fn every_command_parses_with_its_options.

    #[test]
    fn usage_mistakes_are_refused() {
        assert!(
            care(&["candor", "exclude", "add"]).is_err(),
            "a path or a rule is required"
        );
        assert!(care(&["candor", "exclude", "add", "--rule", "x", "--exact"]).is_err());
        assert!(care(&["candor", "clean", "plan", "--json", "--markdown"]).is_err());
        assert!(care(&["candor", "history", "--kind", "nope"]).is_err());
        assert!(care(&["candor", "report", "0"]).is_err());
    } // End of fn usage_mistakes_are_refused.

    #[test]
    fn undo_recover_takes_exactly_one_direction() {
        let resume = care(&["candor", "undo", "recover", "s1", "--resume"]);
        let roll_back = care(&["candor", "undo", "recover", "s1", "--roll-back"]);

        assert!(
            matches!(resume, Ok(CareCommand::UndoRecover(args)) if args.direction == RecoverDirection::Resume && args.session.session == "s1")
        );
        assert!(
            matches!(roll_back, Ok(CareCommand::UndoRecover(args)) if args.direction == RecoverDirection::RollBack)
        );
        assert!(care(&["candor", "undo", "recover", "s1"]).is_err());
        assert!(care(&["candor", "undo", "recover", "s1", "--resume", "--roll-back"]).is_err());
        assert!(care(&["candor", "undo", "recover", "--resume"]).is_err());
    } // End of fn undo_recover_takes_exactly_one_direction.

    #[test]
    fn html_is_offered_for_plans_runs_and_reports_only() {
        let report = care(&["candor", "report", "3", "--html"]);
        let plan = care(&["candor", "clean", "plan", "--html"]);

        assert!(
            matches!(report, Ok(CareCommand::Report(args)) if args.format == ReportFormat::Html)
        );
        assert!(
            matches!(plan, Ok(CareCommand::CleanPlan(args)) if args.format == ReportFormat::Html)
        );
        assert!(care(&["candor", "report", "3", "--html", "--json"]).is_err());
        assert!(care(&["candor", "history", "--html"]).is_err());
    } // End of fn html_is_offered_for_plans_runs_and_reports_only.

    #[test]
    fn scheduled_clean_parses_the_task_arguments_and_needs_both_switches() {
        let line = [
            "candor",
            "clean",
            "--scheduled",
            "--plan-only",
            "--rule",
            "a.b",
        ];
        let parsed = care(&line);

        assert!(
            matches!(parsed, Ok(CareCommand::CleanPlan(args)) if args.scheduled && args.rule_ids == ["a.b"])
        );
        assert!(care(&["candor", "clean", "--scheduled", "--rule", "a"]).is_err());
        assert!(care(&["candor", "clean", "--plan-only", "--rule", "a"]).is_err());
        assert!(care(&["candor", "clean"]).is_err());

        let plain = care(&["candor", "clean", "plan"]);

        assert!(matches!(plain, Ok(CareCommand::CleanPlan(args)) if !args.scheduled));
    } // End of fn scheduled_clean_parses_the_task_arguments_and_needs_both_switches.

    #[test]
    fn history_kind_recovery_is_accepted() {
        let parsed = care(&["candor", "history", "--kind", "recovery"]);

        assert!(
            matches!(parsed, Ok(CareCommand::History(args)) if args.kind == Some(HistoryKind::Recovery))
        );
    } // End of fn history_kind_recovery_is_accepted.
} // End of mod tests.
