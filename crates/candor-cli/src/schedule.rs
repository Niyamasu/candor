//! The Phase 5 scheduling commands (PLAN.md "History, reports and automation (I)").
//!
//! ```text
//! candor schedule show   [--data-dir DIR]
//! candor schedule apply  [--dry-run] [--data-dir DIR]
//! candor schedule remove [--dry-run] [--data-dir DIR]
//! ```
//!
//! The schedule lives in `config.toml` in the data folder (written by the GUI's Schedule page
//! or by hand). `show` only reads it. `apply` brings Task Scheduler in line with it: the scan
//! task runs `candor scan --report-only --profile <name>` and changes nothing; the cleaning
//! task, off by default and Safe-only, runs `candor clean --scheduled --plan-only`, which only
//! prepares a plan for the user to confirm. `remove` deletes both of Candor's own tasks. Every
//! task is registered for the current user with least privilege, so no command here needs
//! administrator rights; `--dry-run` lists the task changes without making them.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use candor_core::config::{
    ConfigError, ConfigSource, LoadedConfig, config_path, load_config, read_config,
};
use candor_core::schedule::{
    CLEAN_TASK_PATH, CleanSchedule, SCAN_TASK_PATH, ScheduleConfig, ScheduleTasks, apply_tasks,
    plan_tasks_in,
};
use candor_os::{
    Message, OwnTaskSpec, TaskPath, TaskSchedule, TaskStore, TimeOfDay, WeekdaySet, WideText,
};
use candor_rules::RuleSet;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use crate::care::{Finish, emit};
use crate::care_args::CareCommon;
use crate::data_dir::DataDir;
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::scan_text::TextOut;
use crate::text::{line, render};

/// Subcommand and argument ids (clap ids, not message ids).
const SCHEDULE: &str = "schedule";
const SHOW: &str = "show";
const APPLY: &str = "apply";
const REMOVE: &str = "remove";
const DRY_RUN: &str = "dry-run";
const DATA_DIR: &str = "data-dir";

/// The seven `DaysOfWeek` bits, Sunday (1) to Saturday (64), with their day number.
const WEEKDAY_BITS: [(u8, u8); 7] = [(1, 1), (2, 2), (4, 3), (8, 4), (16, 5), (32, 6), (64, 7)];

/// What `candor schedule` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleAction {
    /// `schedule show`: prints the configured schedule.
    Show,
    /// `schedule apply`: registers or removes tasks to match the configuration.
    Apply,
    /// `schedule remove`: deletes both of Candor's own tasks.
    Remove,
} // End of enum ScheduleAction.

/// A parsed `candor schedule` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleArgs {
    /// Shared options (`--data-dir`).
    pub common: CareCommon,
    /// The action.
    pub action: ScheduleAction,
    /// `--dry-run`: list the task changes without making them.
    pub dry_run: bool,
} // End of struct ScheduleArgs.

/// The services `candor schedule` uses.
#[derive(Clone, Copy)]
pub struct ScheduleSystem<'a> {
    /// Task Scheduler (only own `\Candor\` tasks are touched).
    pub tasks: &'a dyn TaskStore,
    /// The absolute path of `candor.exe`, every task's program.
    pub cli_program: &'a Path,
    /// The rule set that scheduled cleaning rules must belong to (and be Safe in).
    pub rules: &'a RuleSet,
} // End of struct ScheduleSystem.

impl std::fmt::Debug for ScheduleSystem<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScheduleSystem")
            .field("cli_program", &self.cli_program)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl std::fmt::Debug for ScheduleSystem.

/// The `schedule` subcommand, with every help text from `cli.ftl`.
#[must_use]
pub fn command(localizer: &Localizer) -> Command {
    let show = leaf(localizer, SHOW, "cli-schedule-show-about");
    let apply = leaf(localizer, APPLY, "cli-schedule-apply-about").arg(dry_run_arg(localizer));
    let remove = leaf(localizer, REMOVE, "cli-schedule-remove-about").arg(dry_run_arg(localizer));

    Command::new(SCHEDULE)
        .about(localizer.text("cli-schedule-about"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommands([show, apply, remove])
} // End of fn command.

/// Whether `name` is the `schedule` subcommand.
#[must_use]
pub fn is_schedule_subcommand(name: &str) -> bool {
    name == SCHEDULE
} // End of fn is_schedule_subcommand.

/// Turns the matches of `schedule` into [`ScheduleArgs`].
///
/// # Errors
///
/// A clap `MissingSubcommand` error when no known action was given.
pub fn schedule_args(matches: &ArgMatches) -> Result<ScheduleArgs, clap::Error> {
    let Some((name, action_matches)) = matches.subcommand() else {
        return Err(clap::Error::new(ErrorKind::MissingSubcommand));
    }; // End of let-else subcommand.
    let action: ScheduleAction = match name {
        SHOW => ScheduleAction::Show,
        APPLY => ScheduleAction::Apply,
        REMOVE => ScheduleAction::Remove,
        _ => return Err(clap::Error::new(ErrorKind::MissingSubcommand)),
    }; // End of match name.
    let dry_run: bool = action_matches
        .try_get_one::<bool>(DRY_RUN)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    let data_dir: Option<PathBuf> = action_matches
        .get_one::<OsString>(DATA_DIR)
        .map(PathBuf::from);

    Ok(ScheduleArgs {
        common: CareCommon { data_dir },
        action,
        dry_run,
    })
} // End of fn schedule_args.

/// Runs one `candor schedule` command; only `apply` and `remove` without `--dry-run` change
/// Task Scheduler, and only Candor's own tasks.
///
/// # Errors
///
/// [`CliError::Config`] for an unreadable or invalid `config.toml`; a refused schedule
/// (invalid profile, cleaning without time or rules, a rule that is unknown or not Safe) and a
/// Task Scheduler failure as [`CliError::Core`]; output errors.
pub fn run_schedule(
    args: &ScheduleArgs,
    system: ScheduleSystem<'_>,
    data: &DataDir,
    localizer: &Localizer,
    out: &mut dyn Write,
) -> Result<Finish, CliError> {
    let path: PathBuf = config_path(data.root());
    let mut text = TextOut::default();

    match args.action {
        ScheduleAction::Show => {
            let loaded: LoadedConfig = read_config(&path)?;

            text.line(&config_line(&loaded.source, &path, localizer));
            describe_schedule(&mut text, &loaded.config.schedule, localizer);
        }
        ScheduleAction::Apply => {
            let loaded: LoadedConfig = config_for_apply(&path, args.dry_run)?;
            let schedule: &ScheduleConfig = &loaded.config.schedule;
            let tasks: ScheduleTasks =
                plan_tasks_in(schedule, system.cli_program, data.root(), system.rules)?;

            text.line(&config_line(&loaded.source, &path, localizer));
            change_tasks(&mut text, system.tasks, &tasks, args.dry_run, localizer)?;
        }
        ScheduleAction::Remove => {
            // Removal reads no settings: a broken config.toml must never block deleting
            // Candor's own tasks.
            let tasks: ScheduleTasks = removal_tasks();

            change_tasks(&mut text, system.tasks, &tasks, args.dry_run, localizer)?;
        }
    } // End of match action.

    emit(out, &text.into_text())?;
    Ok(Finish::Done)
} // End of fn run_schedule.

/// The settings for `apply`: read-only for a dry run; otherwise loaded, which converts and
/// saves an older file (with a backup) before the tasks are registered.
fn config_for_apply(path: &Path, dry_run: bool) -> Result<LoadedConfig, ConfigError> {
    if dry_run {
        read_config(path)
    } else {
        load_config(path)
    } // End of if dry_run.
} // End of fn config_for_apply.

/// A runnable action with `--data-dir`.
fn leaf(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(localizer.text(about)).arg(
        Arg::new(DATA_DIR)
            .long(DATA_DIR)
            .value_name("DIR")
            .value_parser(value_parser!(OsString))
            .help(localizer.text("cli-arg-data-dir")),
    )
} // End of fn leaf.

/// `--dry-run`.
fn dry_run_arg(localizer: &Localizer) -> Arg {
    Arg::new(DRY_RUN)
        .long(DRY_RUN)
        .action(ArgAction::SetTrue)
        .help(localizer.text("cli-arg-schedule-dry-run"))
} // End of fn dry_run_arg.

/// Where the settings came from.
fn config_line(source: &ConfigSource, path: &Path, localizer: &Localizer) -> String {
    let path_text: String = path.display().to_string();
    let is_missing = matches!(source, ConfigSource::Missing);
    let id: &'static str = if is_missing {
        "cli-schedule-config-missing"
    } else {
        "cli-schedule-config-file"
    }; // End of if is_missing.

    line(localizer, id, &[("path", path_text)])
} // End of fn config_line.

/// The scan and cleaning lines of `schedule`.
fn describe_schedule(text: &mut TextOut, schedule: &ScheduleConfig, localizer: &Localizer) {
    let scan_line: String = match &schedule.scan {
        Some(scan) => line(
            localizer,
            "cli-schedule-scan",
            &[
                ("when", when_text(&scan.when, localizer)),
                ("profile", scan.profile.clone()),
            ],
        ),
        None => line(localizer, "cli-schedule-scan-none", &[]),
    }; // End of match scan.

    text.line(&scan_line);
    text.line(&clean_line(&schedule.clean, localizer));
} // End of fn describe_schedule.

/// The scheduled-cleaning line: off, incomplete (turned on without a time or without rules,
/// which `apply` refuses), or when and which Safe rules.
fn clean_line(clean: &CleanSchedule, localizer: &Localizer) -> String {
    let when: Option<&TaskSchedule> = clean.when.as_ref().filter(|_| clean.enabled);
    let is_incomplete = clean.enabled && (clean.when.is_none() || clean.rules.is_empty());

    if is_incomplete {
        return line(localizer, "cli-schedule-clean-incomplete", &[]);
    } // End of if is_incomplete.

    match when {
        Some(when) => line(
            localizer,
            "cli-schedule-clean",
            &[
                ("when", when_text(when, localizer)),
                ("rules", clean.rules.join(", ")),
            ],
        ),
        None => line(localizer, "cli-schedule-clean-off", &[]),
    } // End of match when.
} // End of fn clean_line.

/// "every day at 09:30" or "every Monday, Friday at 18:00".
fn when_text(when: &TaskSchedule, localizer: &Localizer) -> String {
    match when {
        TaskSchedule::Daily { at } => line(
            localizer,
            "cli-schedule-when-daily",
            &[("time", time_text(*at))],
        ),
        TaskSchedule::Weekly { days, at } => line(
            localizer,
            "cli-schedule-when-weekly",
            &[
                ("days", days_text(*days, localizer)),
                ("time", time_text(*at)),
            ],
        ),
    } // End of match when.
} // End of fn when_text.

/// `HH:MM` (24-hour, the task's local time).
fn time_text(at: TimeOfDay) -> String {
    format!("{:02}:{:02}", at.hour(), at.minute())
} // End of fn time_text.

/// The weekday names of `days`, Sunday first.
fn days_text(days: WeekdaySet, localizer: &Localizer) -> String {
    let bits: u8 = days.bits();
    let names: Vec<String> = WEEKDAY_BITS
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, number)| day_name(*number, localizer))
        .collect();

    names.join(", ")
} // End of fn days_text.

/// The weekday name of `number` (1 = Sunday); passed as a number so the Fluent selector
/// matches its numeric keys.
fn day_name(number: u8, localizer: &Localizer) -> String {
    let message = Message::new("cli-schedule-day").with_arg("day", i64::from(number));

    render(localizer, &message)
} // End of fn day_name.

/// The changes that delete both own tasks.
fn removal_tasks() -> ScheduleTasks {
    ScheduleTasks {
        register: Vec::new(),
        remove: vec![task_path(SCAN_TASK_PATH), task_path(CLEAN_TASK_PATH)],
    }
} // End of fn removal_tasks.

/// Lists `tasks`, then applies them unless `dry_run`.
fn change_tasks(
    text: &mut TextOut,
    store: &dyn TaskStore,
    tasks: &ScheduleTasks,
    dry_run: bool,
    localizer: &Localizer,
) -> Result<(), CliError> {
    for spec in &tasks.register {
        text.line(&register_line(spec, localizer));
    } // End of for spec.

    for path in &tasks.remove {
        text.line(&line(
            localizer,
            "cli-schedule-task-remove",
            &[("path", path.0.to_string_lossy())],
        ));
    } // End of for path.

    if dry_run {
        text.line(&line(localizer, "cli-schedule-dry-run", &[]));
        return Ok(());
    } // End of if dry_run.

    apply_tasks(store, tasks)?;
    text.line(&line(localizer, "cli-schedule-applied", &[]));
    Ok(())
} // End of fn change_tasks.

/// One task to register: path, program and arguments.
fn register_line(spec: &OwnTaskSpec, localizer: &Localizer) -> String {
    let program: String = spec.program.display().to_string();

    line(
        localizer,
        "cli-schedule-task-register",
        &[
            ("path", spec.path.0.to_string_lossy()),
            ("program", program),
            ("arguments", spec.arguments.to_string_lossy()),
        ],
    )
} // End of fn register_line.

/// A task path from its text.
fn task_path(text: &str) -> TaskPath {
    TaskPath(WideText::from(text))
} // End of fn task_path.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_core::config::{AppConfig, save_config};
    use candor_core::schedule::ScanSchedule;
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::FakeTaskStore;

    fn localizer() -> Localizer {
        Localizer::en_us().unwrap()
    } // End of fn localizer.

    fn rules() -> RuleSet {
        candor_rules::load_rule_set(crate::care::BUILT_IN_RULES).unwrap()
    } // End of fn rules.

    fn data(sandbox: &Sandbox) -> DataDir {
        DataDir::resolve(Some(&sandbox.path().join("data")), None).unwrap()
    } // End of fn data.

    fn args(action: ScheduleAction, dry_run: bool) -> ScheduleArgs {
        ScheduleArgs {
            common: CareCommon::default(),
            action,
            dry_run,
        }
    } // End of fn args.

    fn save(data: &DataDir, schedule: ScheduleConfig) {
        std::fs::create_dir_all(data.root()).unwrap();

        let config = AppConfig {
            schedule,
            ..AppConfig::default()
        };

        save_config(&config_path(data.root()), &config).unwrap();
    } // End of fn save.

    fn daily_scan() -> ScheduleConfig {
        ScheduleConfig {
            scan: Some(ScanSchedule {
                when: TaskSchedule::Daily {
                    at: TimeOfDay::new(9, 30).unwrap(),
                },
                profile: "home".to_owned(),
            }),
            clean: CleanSchedule::default(),
        }
    } // End of fn daily_scan.

    fn run(args: &ScheduleArgs, store: &FakeTaskStore, data: &DataDir) -> Result<String, CliError> {
        let rules = rules();
        let program = PathBuf::from(r"D:\Apps\Candor\candor.exe");
        let system = ScheduleSystem {
            tasks: store,
            cli_program: &program,
            rules: &rules,
        };
        let mut out: Vec<u8> = Vec::new();

        run_schedule(args, system, data, &localizer(), &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    } // End of fn run.

    #[test]
    fn weekday_names_follow_the_task_scheduler_bits() {
        let localizer = localizer();
        let days = WeekdaySet::from_bits(2 | 32).unwrap();

        assert_eq!(days_text(days, &localizer), "Monday, Friday");
    } // End of fn weekday_names_follow_the_task_scheduler_bits.

    #[test]
    fn parses_every_action() {
        let localizer = localizer();
        let matches = command(&localizer)
            .try_get_matches_from(["schedule", "apply", "--dry-run", "--data-dir", r"D:\d"])
            .unwrap();
        let parsed = schedule_args(&matches).unwrap();

        assert_eq!(parsed.action, ScheduleAction::Apply);
        assert!(parsed.dry_run);
        assert_eq!(parsed.common.data_dir, Some(PathBuf::from(r"D:\d")));
        assert!(
            command(&localizer)
                .try_get_matches_from(["schedule", "show", "--dry-run"])
                .is_err()
        );
    } // End of fn parses_every_action.

    #[test]
    fn show_without_settings_says_nothing_is_scheduled_and_creates_nothing() {
        let sandbox = Sandbox::new("p5-cli-schedule-show").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();

        let text = run(&args(ScheduleAction::Show, false), &store, &data).unwrap();

        assert!(text.contains("nothing is scheduled"), "{text}");
        assert!(!data.root().exists());
        assert!(store.own_tasks().is_empty());
    } // End of fn show_without_settings_says_nothing_is_scheduled_and_creates_nothing.

    #[test]
    fn dry_run_lists_the_report_only_scan_task_and_changes_nothing() {
        let sandbox = Sandbox::new("p5-cli-schedule-dry").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();

        save(&data, daily_scan());

        let text = run(&args(ScheduleAction::Apply, true), &store, &data).unwrap();

        assert!(text.contains("scan --report-only --profile home"), "{text}");
        assert!(!text.contains("--rule"), "cleaning stays off: {text}");
        assert!(text.contains("Scheduled cleaning"), "{text}");
        assert!(text.contains("Dry run"), "{text}");
        assert!(store.own_tasks().is_empty());
    } // End of fn dry_run_lists_the_report_only_scan_task_and_changes_nothing.

    #[test]
    fn apply_registers_the_scan_and_removes_the_disabled_cleaning_task() {
        let sandbox = Sandbox::new("p5-cli-schedule-apply").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();

        save(&data, daily_scan());
        run(&args(ScheduleAction::Apply, false), &store, &data).unwrap();

        let registered: Vec<String> = store
            .own_tasks()
            .iter()
            .map(|spec| spec.path.0.to_string_lossy())
            .collect();

        assert_eq!(registered, vec![SCAN_TASK_PATH.to_owned()]);
    } // End of fn apply_registers_the_scan_and_removes_the_disabled_cleaning_task.

    #[test]
    fn apply_refuses_a_review_rule_and_registers_nothing() {
        let sandbox = Sandbox::new("p5-cli-schedule-review").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();
        let mut schedule = daily_scan();

        schedule.clean = CleanSchedule {
            enabled: true,
            when: Some(TaskSchedule::Daily {
                at: TimeOfDay::new(3, 0).unwrap(),
            }),
            rules: vec!["downloads.old".to_owned()],
        };
        save(&data, schedule);

        let result = run(&args(ScheduleAction::Apply, false), &store, &data);

        assert!(matches!(result, Err(CliError::Core(_))), "{result:?}");
        assert!(store.own_tasks().is_empty());
    } // End of fn apply_refuses_a_review_rule_and_registers_nothing.

    #[test]
    fn remove_works_with_a_broken_config_and_leaves_it_unchanged() {
        let sandbox = Sandbox::new("p5-cli-schedule-remove-broken").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();
        let path: PathBuf = config_path(data.root());

        std::fs::create_dir_all(data.root()).unwrap();
        std::fs::write(&path, "this is [not toml").unwrap();

        let removed = run(&args(ScheduleAction::Remove, false), &store, &data);
        let shown = run(&args(ScheduleAction::Show, false), &store, &data);

        assert!(removed.is_ok(), "{removed:?}");
        assert!(matches!(shown, Err(CliError::Config(_))), "{shown:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "this is [not toml");
    } // End of fn remove_works_with_a_broken_config_and_leaves_it_unchanged.

    #[test]
    fn show_says_when_enabled_cleaning_is_incomplete() {
        let sandbox = Sandbox::new("p5-cli-schedule-incomplete").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();
        let mut schedule = daily_scan();

        schedule.clean = CleanSchedule {
            enabled: true,
            when: None,
            rules: Vec::new(),
        };
        save(&data, schedule);

        let text: String = run(&args(ScheduleAction::Show, false), &store, &data).unwrap();

        assert!(text.contains("turned on but incomplete"), "{text}");
        assert!(!text.contains("Scheduled cleaning: off"), "{text}");
    } // End of fn show_says_when_enabled_cleaning_is_incomplete.

    #[test]
    fn apply_names_the_data_folder_in_the_task_and_a_dry_run_registers_nothing() {
        let sandbox = Sandbox::new("p5-cli-schedule-data-dir").unwrap();
        let data = data(&sandbox);
        let store = FakeTaskStore::default();

        save(&data, daily_scan());
        run(&args(ScheduleAction::Apply, true), &store, &data).unwrap();

        assert!(store.own_tasks().is_empty(), "a dry run registers nothing");

        run(&args(ScheduleAction::Apply, false), &store, &data).unwrap();

        let expected: String = format!(" --data-dir \"{}\"", data.root().display());
        let arguments: Vec<String> = store
            .own_tasks()
            .iter()
            .map(|spec| spec.arguments.to_string_lossy())
            .collect();

        assert_eq!(arguments.len(), 1);
        assert!(arguments[0].ends_with(&expected), "{arguments:?}");
    } // End of fn apply_names_the_data_folder_in_the_task_and_a_dry_run_registers_nothing.
} // End of mod tests.
