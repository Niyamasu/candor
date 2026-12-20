//! Scheduled scans and scheduled cleaning through Task Scheduler (PLAN.md "History, reports
//! and automation (I)", Phase 5 "Scheduling").
//!
//! - A scheduled scan is a task in `\Candor\` that runs `candor scan --report-only --profile
//!   <name>` ([`SCAN_TASK_ARGUMENTS`]): it changes nothing.
//! - Scheduled cleaning is off by default ([`CleanSchedule::enabled`] is `false`), lists only
//!   Safe rules the user named, and its task only *prepares* a plan (`candor clean --scheduled
//!   --plan-only --rule <id> ...`, [`CLEAN_TASK_ARGUMENTS`]) that the user confirms later:
//!   question 29 is open, so a run never counts as a standing confirmation (rule 2).
//! - Every task is registered by the [`TaskStore`] for the current user with the interactive
//!   token, run level LUA (least privilege) and no stored password, so it runs only while the
//!   user is signed in; nothing needs admin.
//! - Every value that reaches a task's argument string is checked first: profile names and
//!   rule ids use only ASCII letters, digits, `.`, `-` and `_` and never start with `-`, so a
//!   crafted configuration or rules file cannot add arguments.

use std::path::Path;

use candor_os::{
    Message, OsError, OsErrorKind, OwnTaskSpec, TaskPath, TaskSchedule, TaskStore, ToMessage,
    WideText,
};
use candor_rules::{RiskLevel, RuleSet};
use serde::{Deserialize, Serialize};

/// The task path of the scheduled scan.
pub const SCAN_TASK_PATH: &str = r"\Candor\Scheduled scan";

/// The task path of scheduled cleaning (plan preparation).
pub const CLEAN_TASK_PATH: &str = r"\Candor\Scheduled cleaning";

/// The longest scan profile name.
pub const MAX_PROFILE_NAME: usize = 64;

/// The longest rule id accepted on a task's argument string.
pub const MAX_RULE_ID: usize = 128;

/// The argument string of the scheduled scan, before the profile name.
pub const SCAN_TASK_ARGUMENTS: &str = "scan --report-only --profile";

/// The argument string of scheduled cleaning, before the `--rule <id>` pairs: the run only
/// prepares a plan for the user to confirm.
pub const CLEAN_TASK_ARGUMENTS: &str = "clean --scheduled --plan-only";

/// A scheduled scan: when, and which saved scan profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanSchedule {
    /// When the scan runs.
    pub when: TaskSchedule,
    /// The scan profile name (ASCII letters, digits, `-` and `_`, 1 to [`MAX_PROFILE_NAME`]).
    pub profile: String,
} // End of struct ScanSchedule.

/// Scheduled cleaning; off unless the user enables it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanSchedule {
    /// `schedule.clean.enabled`; `false` by default.
    #[serde(default)]
    pub enabled: bool,
    /// When the plan is prepared (required when enabled).
    #[serde(default)]
    pub when: Option<TaskSchedule>,
    /// The Safe rule ids the user listed (required and Safe-only when enabled).
    #[serde(default)]
    pub rules: Vec<String>,
} // End of struct CleanSchedule.

/// The `[schedule]` part of `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    /// The scheduled scan, or `None` for none.
    #[serde(default)]
    pub scan: Option<ScanSchedule>,
    /// Scheduled cleaning.
    #[serde(default)]
    pub clean: CleanSchedule,
} // End of struct ScheduleConfig.

/// The task changes that bring Task Scheduler in line with a [`ScheduleConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleTasks {
    /// Tasks to register (replacing a task of the same path).
    pub register: Vec<OwnTaskSpec>,
    /// Own tasks to delete.
    pub remove: Vec<TaskPath>,
} // End of struct ScheduleTasks.

/// Why a schedule was refused or could not be applied.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScheduleError {
    /// The profile name is empty, too long or has a character outside `[A-Za-z0-9_-]`.
    #[error("scan profile name {name:?} is not valid")]
    InvalidProfile {
        /// The name given.
        name: String,
    },
    /// Cleaning is enabled without a time.
    #[error("scheduled cleaning is enabled without a schedule")]
    CleanWithoutSchedule,
    /// Cleaning is enabled without any rule.
    #[error("scheduled cleaning is enabled without rules")]
    CleanWithoutRules,
    /// A listed rule is not in the rule set.
    #[error("rule {rule_id} is not in the rule set")]
    UnknownRule {
        /// The rule id.
        rule_id: String,
    },
    /// A listed rule is not Safe (scheduled cleaning is Safe-only).
    #[error("rule {rule_id} is not a Safe rule")]
    RuleNotSafe {
        /// The rule id.
        rule_id: String,
    },
    /// A rule id cannot be written on a task's argument string (a space, quote, leading `-`
    /// or a character outside `[A-Za-z0-9._-]`, or longer than [`MAX_RULE_ID`]).
    #[error("rule id {rule_id:?} cannot be passed to a scheduled task")]
    InvalidRuleId {
        /// The rule id.
        rule_id: String,
    },
    /// The program path is not absolute.
    #[error("the program path is not absolute")]
    RelativeProgram,
    /// The data folder cannot be written on a task's argument string: not absolute, not
    /// Unicode, or holding a quote or a control character.
    #[error("the data folder cannot be passed to a scheduled task")]
    InvalidDataDir,
    /// Task Scheduler refused a change.
    #[error(transparent)]
    Os(#[from] OsError),
} // End of enum ScheduleError.

impl ToMessage for ScheduleError {
    fn to_message(&self) -> Message {
        match self {
            Self::InvalidProfile { name } => {
                Message::new("schedule-error-invalid-profile").with_arg("name", name.clone())
            }
            Self::CleanWithoutSchedule => Message::new("schedule-error-clean-without-schedule"),
            Self::CleanWithoutRules => Message::new("schedule-error-clean-without-rules"),
            Self::UnknownRule { rule_id } => {
                Message::new("schedule-error-unknown-rule").with_arg("rule", rule_id.clone())
            }
            Self::RuleNotSafe { rule_id } => {
                Message::new("schedule-error-rule-not-safe").with_arg("rule", rule_id.clone())
            }
            Self::InvalidRuleId { rule_id } => {
                Message::new("schedule-error-invalid-rule-id").with_arg("rule", rule_id.clone())
            }
            Self::RelativeProgram => Message::new("schedule-error-relative-program"),
            Self::InvalidDataDir => Message::new("schedule-error-invalid-data-dir"),
            Self::Os(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for ScheduleError.

/// Checks `config` without building tasks: a valid profile name, and, when cleaning is
/// enabled, a time and at least one rule, each known, Safe and safe to pass as an argument.
///
/// # Errors
///
/// Every [`ScheduleError`] variant except `Os` and `RelativeProgram`.
pub fn validate_schedule(config: &ScheduleConfig, rules: &RuleSet) -> Result<(), ScheduleError> {
    if let Some(scan) = &config.scan {
        check_profile(&scan.profile)?;
    } // End of if let scan.

    if config.clean.enabled {
        clean_when(&config.clean)?;
        check_clean_rules(&config.clean.rules, rules)?;
    } // End of if clean enabled.

    Ok(())
} // End of fn validate_schedule.

/// The task changes for `config`, with `cli_program` (the absolute path of `candor.exe`) as
/// every task's program; validates the profile name and the Safe-only rule list first, so a
/// refused configuration changes nothing.
///
/// # Errors
///
/// Every [`ScheduleError`] variant except `Os`.
pub fn plan_tasks(
    config: &ScheduleConfig,
    cli_program: &Path,
    rules: &RuleSet,
) -> Result<ScheduleTasks, ScheduleError> {
    let is_relative = !cli_program.is_absolute();

    if is_relative {
        return Err(ScheduleError::RelativeProgram);
    } // End of if is_relative.

    validate_schedule(config, rules)?;

    let mut tasks = ScheduleTasks::default();

    match &config.scan {
        Some(scan) => tasks.register.push(scan_task(scan, cli_program)),
        None => tasks.remove.push(task_path(SCAN_TASK_PATH)),
    } // End of match config.scan.

    match clean_task(&config.clean, cli_program) {
        Some(spec) => tasks.register.push(spec),
        None => tasks.remove.push(task_path(CLEAN_TASK_PATH)),
    } // End of match clean_task.

    Ok(tasks)
} // End of fn plan_tasks.

/// [`plan_tasks`], with `--data-dir "<data_dir>"` appended to every registered task's
/// arguments, so the task reads the profile and writes the history of the same data folder
/// the settings came from.
///
/// # Errors
///
/// Every error of [`plan_tasks`]; [`ScheduleError::InvalidDataDir`] when `data_dir` cannot be
/// passed on an argument string.
pub fn plan_tasks_in(
    config: &ScheduleConfig,
    cli_program: &Path,
    data_dir: &Path,
    rules: &RuleSet,
) -> Result<ScheduleTasks, ScheduleError> {
    let suffix: Vec<u16> = data_dir_argument(data_dir)?;
    let mut tasks: ScheduleTasks = plan_tasks(config, cli_program, rules)?;

    for spec in &mut tasks.register {
        let arguments: Vec<u16> = [spec.arguments.units(), suffix.as_slice()].concat();

        spec.arguments = WideText::from_units(arguments);
    } // End of for spec.

    Ok(tasks)
} // End of fn plan_tasks_in.

/// ` --data-dir "<data_dir>"` as UTF-16 units. Backslashes right before the closing quote are
/// doubled, so the command-line parser keeps them and still sees the quote (`D:\` stays a
/// drive root).
fn data_dir_argument(data_dir: &Path) -> Result<Vec<u16>, ScheduleError> {
    let Some(text) = data_dir.to_str() else {
        return Err(ScheduleError::InvalidDataDir);
    }; // End of let-else text.
    let is_relative = !data_dir.is_absolute();
    let has_forbidden = text.chars().any(|ch| ch == '"' || ch.is_control());

    if is_relative || has_forbidden {
        return Err(ScheduleError::InvalidDataDir);
    } // End of if is_relative or has_forbidden.

    let trailing: usize = text.chars().rev().take_while(|ch| *ch == '\\').count();
    let doubled: String = "\\".repeat(trailing);
    let argument: String = format!(" --data-dir \"{text}{doubled}\"");

    Ok(argument.encode_utf16().collect())
} // End of fn data_dir_argument.

/// Registers and removes the tasks in `tasks` through `store`; a task already absent counts
/// as removed.
///
/// # Errors
///
/// [`ScheduleError::Os`] for the first refused change (earlier changes stay).
pub fn apply_tasks(store: &dyn TaskStore, tasks: &ScheduleTasks) -> Result<(), ScheduleError> {
    for spec in &tasks.register {
        store.register_own(spec)?;
    } // End of for spec.

    for path in &tasks.remove {
        let result: Result<(), OsError> = store.delete_own(path);
        let is_absent = matches!(&result, Err(error) if is_not_found(error));

        if !is_absent {
            result?;
        } // End of if is_absent.
    } // End of for path.

    Ok(())
} // End of fn apply_tasks.

/// True when `name` is a valid scan profile name.
#[must_use]
pub fn is_valid_profile_name(name: &str) -> bool {
    let has_length = !name.is_empty() && name.len() <= MAX_PROFILE_NAME;
    let has_only_allowed = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    let starts_with_dash = name.starts_with('-');

    has_length && has_only_allowed && !starts_with_dash
} // End of fn is_valid_profile_name.

/// True when `rule_id` can be written on a task's argument string as one argument.
#[must_use]
pub fn is_argument_safe_rule_id(rule_id: &str) -> bool {
    let has_length = !rule_id.is_empty() && rule_id.len() <= MAX_RULE_ID;
    let has_only_allowed = rule_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    let starts_with_dash = rule_id.starts_with('-');

    has_length && has_only_allowed && !starts_with_dash
} // End of fn is_argument_safe_rule_id.

/// Refuses an invalid profile name.
fn check_profile(profile: &str) -> Result<(), ScheduleError> {
    let is_valid = is_valid_profile_name(profile);

    if is_valid {
        Ok(())
    } else {
        Err(ScheduleError::InvalidProfile {
            name: profile.to_owned(),
        })
    } // End of if is_valid.
} // End of fn check_profile.

/// The time of enabled cleaning.
fn clean_when(clean: &CleanSchedule) -> Result<TaskSchedule, ScheduleError> {
    clean.when.ok_or(ScheduleError::CleanWithoutSchedule)
} // End of fn clean_when.

/// Refuses an empty list, and any rule that is not argument-safe, unknown or not Safe.
fn check_clean_rules(rule_ids: &[String], rules: &RuleSet) -> Result<(), ScheduleError> {
    let has_no_rules = rule_ids.is_empty();

    if has_no_rules {
        return Err(ScheduleError::CleanWithoutRules);
    } // End of if has_no_rules.

    for rule_id in rule_ids {
        check_safe_rule(rules, rule_id)?;
    } // End of for rule_id.

    Ok(())
} // End of fn check_clean_rules.

/// The task of a scheduled scan (the profile name was validated).
fn scan_task(scan: &ScanSchedule, cli_program: &Path) -> OwnTaskSpec {
    let arguments: String = format!("{SCAN_TASK_ARGUMENTS} {}", scan.profile);

    OwnTaskSpec {
        path: task_path(SCAN_TASK_PATH),
        program: cli_program.to_path_buf(),
        arguments: WideText::from(arguments.as_str()),
        schedule: Some(scan.when),
    }
} // End of fn scan_task.

/// The plan-preparation task of scheduled cleaning, or `None` when it is off (the time and
/// rules were validated).
fn clean_task(clean: &CleanSchedule, cli_program: &Path) -> Option<OwnTaskSpec> {
    'done: {
        if !clean.enabled {
            break 'done None;
        } // End of if clean.enabled.

        let Some(when) = clean.when else {
            break 'done None;
        }; // End of let-else when.
        let arguments: String = clean_arguments(&clean.rules);

        Some(OwnTaskSpec {
            path: task_path(CLEAN_TASK_PATH),
            program: cli_program.to_path_buf(),
            arguments: WideText::from(arguments.as_str()),
            schedule: Some(when),
        })
    } // End of block 'done.
} // End of fn clean_task.

/// `clean --scheduled --plan-only --rule a --rule b`, each rule once, in the listed order.
fn clean_arguments(rule_ids: &[String]) -> String {
    let mut arguments: String = CLEAN_TASK_ARGUMENTS.to_owned();
    let mut seen: Vec<&str> = Vec::with_capacity(rule_ids.len());

    for rule_id in rule_ids {
        let is_repeat = seen.contains(&rule_id.as_str());

        if is_repeat {
            continue;
        } // End of if is_repeat.

        seen.push(rule_id);
        arguments.push_str(" --rule ");
        arguments.push_str(rule_id);
    } // End of for rule_id.

    arguments
} // End of fn clean_arguments.

/// Refuses a rule id that is not argument-safe, unknown or not Safe.
fn check_safe_rule(rules: &RuleSet, rule_id: &str) -> Result<(), ScheduleError> {
    let is_argument_safe = is_argument_safe_rule_id(rule_id);

    if !is_argument_safe {
        return Err(ScheduleError::InvalidRuleId {
            rule_id: rule_id.to_owned(),
        });
    } // End of if is_argument_safe.

    let Some(rule) = rules.rule(rule_id) else {
        return Err(ScheduleError::UnknownRule {
            rule_id: rule_id.to_owned(),
        });
    }; // End of let-else rule.
    let is_safe = rule.risk == RiskLevel::Safe;

    if is_safe {
        Ok(())
    } else {
        Err(ScheduleError::RuleNotSafe {
            rule_id: rule_id.to_owned(),
        })
    } // End of if is_safe.
} // End of fn check_safe_rule.

/// A task path from its text.
fn task_path(text: &str) -> TaskPath {
    TaskPath(WideText::from(text))
} // End of fn task_path.

/// True when an OS error says the task does not exist.
fn is_not_found(error: &OsError) -> bool {
    error.kind() == OsErrorKind::NotFound
} // End of fn is_not_found.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_refuse_spaces_quotes_and_leading_dashes() {
        for name in ["daily", "Home_1", "a-b"] {
            assert!(is_valid_profile_name(name), "{name}");
        } // End of for valid name.

        let too_long: String = "a".repeat(MAX_PROFILE_NAME + 1);

        for name in ["", "two words", "x\"y", "-x", "a.b", too_long.as_str()] {
            assert!(!is_valid_profile_name(name), "{name}");
        } // End of for invalid name.
    } // End of fn profile_names_refuse_spaces_quotes_and_leading_dashes.

    #[test]
    fn rule_ids_refuse_anything_that_would_split_an_argument() {
        assert!(is_argument_safe_rule_id("browser.chrome.cache"));

        for rule_id in ["", "a b", "a\"b", "--permanent", "a\tb", "é"] {
            assert!(!is_argument_safe_rule_id(rule_id), "{rule_id}");
        } // End of for rule_id.
    } // End of fn rule_ids_refuse_anything_that_would_split_an_argument.

    #[test]
    fn clean_arguments_list_each_rule_once_in_order() {
        let rule_ids: Vec<String> = vec!["b".to_owned(), "a".to_owned(), "b".to_owned()];

        assert_eq!(
            clean_arguments(&rule_ids),
            "clean --scheduled --plan-only --rule b --rule a"
        );
    } // End of fn clean_arguments_list_each_rule_once_in_order.
} // End of mod tests.
