//! The Schedule page: scheduled report-only scans, and scheduled cleaning that is off until the
//! user enables it, lists only Safe rules and only prepares a plan (questions 6 and 29).
//!
//! The schedule lives in `config.toml` in the data folder ([`candor_core::config`]); the tasks
//! come from [`candor_core::schedule::plan_tasks`], which builds `candor scan --report-only` and
//! `candor clean --scheduled` (plan preparation) tasks for the current user, no admin.
//!
//! A save is ordered so a failure leaves the old state: the new file is written beside the old
//! one and synced, then the tasks change, then the file replaces the old one; when the tasks
//! cannot change or the file cannot replace the old one, the new file is dropped and the old
//! schedule's tasks are applied again.

use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::commands::session::run_blocking;
use crate::commands::unavailable;
use crate::error::GuiError;
use crate::state::{GuiState, ScheduleServices, lock};
use candor_core::config::{AppConfig, config_to_toml, parse_config};
use candor_core::schedule::{
    CleanSchedule, ScanSchedule, ScheduleConfig, ScheduleError, ScheduleTasks, apply_tasks,
    plan_tasks,
};
use candor_os::{Message, TaskSchedule, TimeOfDay, WeekdaySet};
use candor_rules::{RiskLevel, RuleSet};
use serde::{Deserialize, Serialize};

/// The `kind` of a task that runs every day.
pub const DAILY: &str = "daily";

/// The `kind` of a task that runs on chosen weekdays.
pub const WEEKLY: &str = "weekly";

/// The message id of a `kind` that is neither [`DAILY`] nor [`WEEKLY`].
pub const WHEN_KIND_ID: &str = "gui-error-schedule-kind";

/// The message id of a weekly task with no day or a day above Saturday (6).
pub const WHEN_DAYS_ID: &str = "gui-error-schedule-days";

/// The message id of an hour above 23 or a minute above 59.
pub const WHEN_TIME_ID: &str = "gui-error-schedule-time";

/// The message id of a settings file that could not be read.
pub const CONFIG_READ_ID: &str = "gui-error-config-read";

/// The message id of a settings file that could not be written.
pub const CONFIG_WRITE_ID: &str = "gui-error-config-write";

/// The highest weekday number (Saturday; Sunday is 0).
const SATURDAY: u8 = 6;

/// The extension of the file a save writes before it replaces `config.toml`.
const STAGED_EXTENSION: &str = "toml.new";

/// When a task runs, as the frontend edits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhenView {
    /// `daily` or `weekly`.
    pub kind: String,
    /// Weekdays for `weekly` (0 = Sunday .. 6 = Saturday); ignored for `daily`.
    pub days: Vec<u8>,
    /// Local start hour (0-23).
    pub hour: u8,
    /// Local start minute (0-59).
    pub minute: u8,
} // End of struct WhenView.

/// Both schedules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleView {
    /// The scan schedule, or `None` when no scan is scheduled.
    pub scan: Option<WhenView>,
    /// The saved scan profile the scheduled scan uses (empty when no scan is scheduled).
    pub scan_profile: String,
    /// True when scheduled cleaning is enabled (off by default).
    pub clean_enabled: bool,
    /// The Safe rules scheduled cleaning may use.
    pub clean_rules: Vec<String>,
    /// The cleaning schedule.
    pub clean: Option<WhenView>,
} // End of struct ScheduleView.

/// The current schedules (read on the blocking pool, so the window never freezes).
///
/// # Errors
///
/// [`GuiError`] when the configuration cannot be read.
#[tauri::command]
pub async fn schedule_get(app: tauri::AppHandle) -> Result<ScheduleView, GuiError> {
    run_blocking(app, schedule_of).await
} // End of fn schedule_get.

/// Saves the schedules and registers or removes the tasks (as the current user, no admin); the
/// Task Scheduler calls run on the blocking pool, so the window never freezes.
///
/// # Errors
///
/// [`GuiError`] with the core's message (for example a rule that is not Safe).
#[tauri::command]
pub async fn schedule_set(
    app: tauri::AppHandle,
    schedule: ScheduleView,
) -> Result<ScheduleView, GuiError> {
    run_blocking(app, move |state| apply_schedule(state, &schedule)).await
} // End of fn schedule_set.

/// Reads the schedules from `config.toml` (the defaults when the file does not exist yet:
/// no scan, cleaning off).
///
/// # Errors
///
/// [`GuiError`] `gui-error-config-read` when the file cannot be read, or the core's
/// `schedule-error-config-*` message when it is not valid.
pub fn schedule_of(state: &GuiState) -> Result<ScheduleView, GuiError> {
    let config: AppConfig = read_config(state)?;

    Ok(schedule_view(&config.schedule))
} // End of fn schedule_of.

/// Checks `view`, changes the scheduled tasks and saves it to `config.toml`.
///
/// Scheduled cleaning accepts only Safe rules, even while it is off, and its task only
/// prepares a plan for the user to confirm.
///
/// # Errors
///
/// [`GuiError`] `gui-error-schedule-*` for a bad time, `gui-error-unavailable` without
/// scheduling services, the core's `schedule-error-*` message for a refused schedule or task
/// change, or `gui-error-config-*` when the settings file cannot be read or written. On any of
/// these errors `config.toml` is unchanged, and after a refused task change or a failed file
/// replacement the tasks of the previous schedule are applied again.
pub fn apply_schedule(state: &GuiState, view: &ScheduleView) -> Result<ScheduleView, GuiError> {
    let schedule: ScheduleConfig = schedule_config(state, view)?;
    let Some(services) = state.schedule.as_ref() else {
        return Err(unavailable(state));
    }; // End of let-else services.
    let services = lock(services);

    check_clean_rules(&schedule.clean, &services.rules)
        .map_err(|failure| core_error(state, &failure))?;

    let tasks: ScheduleTasks = plan_tasks(&schedule, &services.cli_program, &services.rules)
        .map_err(|failure| core_error(state, &failure))?;
    let previous: AppConfig = read_config(state)?;
    let next = AppConfig {
        schedule,
        ..previous.clone()
    };

    let staged: PathBuf = stage_config(state, &next)?;
    let saved: Result<(), GuiError> = apply_and_commit(state, &services, &tasks, &staged);

    if let Err(error) = saved {
        restore_tasks(&services, &previous.schedule);
        discard_staged(&staged);
        return Err(error);
    } // End of if let saved.

    Ok(schedule_view(&next.schedule))
} // End of fn apply_schedule.

/// Applies `tasks`, then replaces `config.toml` with the `staged` file.
fn apply_and_commit(
    state: &GuiState,
    services: &ScheduleServices,
    tasks: &ScheduleTasks,
    staged: &Path,
) -> Result<(), GuiError> {
    let path: PathBuf = state.config_path();

    apply_tasks(services.tasks.as_ref(), tasks).map_err(|failure| core_error(state, &failure))?;
    std::fs::rename(staged, &path).map_err(|_| path_error(state, CONFIG_WRITE_ID, &path))
} // End of fn apply_and_commit.

/// Re-applies the tasks of `schedule` (best effort after a failed save: the core applies
/// task changes in order, so a refusal half-way can leave earlier changes in place).
fn restore_tasks(services: &ScheduleServices, schedule: &ScheduleConfig) {
    let planned: Result<ScheduleTasks, ScheduleError> =
        plan_tasks(schedule, &services.cli_program, &services.rules);

    if let Ok(tasks) = planned {
        // Best effort: the caller already reports the failed save; a refusal here leaves the
        // tasks of the new schedule, which the next save or `schedule_get` makes visible.
        let _restored: Result<(), ScheduleError> = apply_tasks(services.tasks.as_ref(), &tasks);
    } // End of if let planned.
} // End of fn restore_tasks.

/// Reads and parses `config.toml`; a missing file gives the defaults.
fn read_config(state: &GuiState) -> Result<AppConfig, GuiError> {
    let path: PathBuf = state.config_path();

    match std::fs::read_to_string(&path) {
        Ok(text) => parse_config(&text).map_err(|failure| core_error(state, &failure)),
        Err(failure) if is_missing(&failure) => Ok(AppConfig::default()),
        Err(_) => Err(path_error(state, CONFIG_READ_ID, &path)),
    } // End of match read_to_string.
} // End of fn read_config.

/// True when a read failed only because the file does not exist.
fn is_missing(failure: &std::io::Error) -> bool {
    failure.kind() == ErrorKind::NotFound
} // End of fn is_missing.

/// Writes `config` beside `config.toml` (synced to disk) and returns the staged path.
fn stage_config(state: &GuiState, config: &AppConfig) -> Result<PathBuf, GuiError> {
    let path: PathBuf = state.config_path();
    let staged: PathBuf = path.with_extension(STAGED_EXTENSION);
    let text: String = config_to_toml(config).map_err(|failure| core_error(state, &failure))?;

    write_synced(&staged, text.as_bytes())
        .map_err(|_| path_error(state, CONFIG_WRITE_ID, &path))?;
    Ok(staged)
} // End of fn stage_config.

/// Creates the parent folder, writes `bytes` to `path` and flushes it to disk.
fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent: Option<&Path> = path.parent();

    if let Some(folder) = parent {
        std::fs::create_dir_all(folder)?;
    } // End of if let parent.

    let mut file: File = File::create(path)?;

    file.write_all(bytes)?;
    file.sync_all()
} // End of fn write_synced.

/// Removes a staged file that will not be used.
fn discard_staged(staged: &Path) {
    // The staged file is only a leftover: `config.toml` is untouched, and the next save
    // overwrites the staged file, so a failed removal changes nothing the user relies on.
    let _removed: std::io::Result<()> = std::fs::remove_file(staged);
} // End of fn discard_staged.

/// Refuses a cleaning rule list that names an unknown or non-Safe rule (checked even while
/// cleaning is off, so the saved list never shows a rule that could not run).
fn check_clean_rules(clean: &CleanSchedule, rules: &RuleSet) -> Result<(), ScheduleError> {
    for rule_id in &clean.rules {
        check_safe_rule(rules, rule_id)?;
    } // End of for rule_id.

    Ok(())
} // End of fn check_clean_rules.

/// Refuses `rule_id` when it is not in `rules` or not Safe.
fn check_safe_rule(rules: &RuleSet, rule_id: &str) -> Result<(), ScheduleError> {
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

/// The core schedule of a view, with every time checked.
fn schedule_config(state: &GuiState, view: &ScheduleView) -> Result<ScheduleConfig, GuiError> {
    let scan: Option<ScanSchedule> = match &view.scan {
        Some(when) => Some(ScanSchedule {
            when: task_schedule(state, when)?,
            profile: view.scan_profile.clone(),
        }),
        None => None,
    }; // End of match view.scan.
    let clean_when: Option<TaskSchedule> = view
        .clean
        .as_ref()
        .map(|when| task_schedule(state, when))
        .transpose()?;
    let clean = CleanSchedule {
        enabled: view.clean_enabled,
        when: clean_when,
        rules: view.clean_rules.clone(),
    };

    Ok(ScheduleConfig { scan, clean })
} // End of fn schedule_config.

/// The trigger of one `WhenView`.
fn task_schedule(state: &GuiState, when: &WhenView) -> Result<TaskSchedule, GuiError> {
    let Some(at) = TimeOfDay::new(when.hour, when.minute) else {
        return Err(id_error(state, WHEN_TIME_ID));
    }; // End of let-else at.

    match when.kind.as_str() {
        DAILY => Ok(TaskSchedule::Daily { at }),
        WEEKLY => weekday_set(&when.days)
            .map(|days| TaskSchedule::Weekly { days, at })
            .ok_or_else(|| id_error(state, WHEN_DAYS_ID)),
        _ => Err(id_error(state, WHEN_KIND_ID)),
    } // End of match when.kind.
} // End of fn task_schedule.

/// The weekday set of day numbers (0 = Sunday), or `None` when empty or above Saturday.
fn weekday_set(days: &[u8]) -> Option<WeekdaySet> {
    let has_invalid_day = days.iter().any(|day| *day > SATURDAY);

    if has_invalid_day {
        return None;
    } // End of if has_invalid_day.

    let bits: u8 = days.iter().fold(0, |bits, day| bits | day_bit(*day));

    WeekdaySet::from_bits(bits)
} // End of fn weekday_set.

/// The `DaysOfWeek` bit of day number `day` (0 = Sunday; 0 for a day above 7).
fn day_bit(day: u8) -> u8 {
    1_u8.checked_shl(u32::from(day)).unwrap_or(0)
} // End of fn day_bit.

/// The view of a core schedule.
fn schedule_view(schedule: &ScheduleConfig) -> ScheduleView {
    let scan: Option<WhenView> = schedule.scan.as_ref().map(|scan| when_view(&scan.when));
    let scan_profile: String = schedule
        .scan
        .as_ref()
        .map(|scan| scan.profile.clone())
        .unwrap_or_default();
    let clean: Option<WhenView> = schedule.clean.when.as_ref().map(when_view);

    ScheduleView {
        scan,
        scan_profile,
        clean_enabled: schedule.clean.enabled,
        clean_rules: schedule.clean.rules.clone(),
        clean,
    }
} // End of fn schedule_view.

/// The view of one trigger.
fn when_view(schedule: &TaskSchedule) -> WhenView {
    match schedule {
        TaskSchedule::Daily { at } => WhenView {
            kind: DAILY.to_owned(),
            days: Vec::new(),
            hour: at.hour(),
            minute: at.minute(),
        },
        TaskSchedule::Weekly { days, at } => WhenView {
            kind: WEEKLY.to_owned(),
            days: weekday_numbers(*days),
            hour: at.hour(),
            minute: at.minute(),
        },
    } // End of match schedule.
} // End of fn when_view.

/// The day numbers (0 = Sunday) of a weekday set, in order.
fn weekday_numbers(days: WeekdaySet) -> Vec<u8> {
    (0..=SATURDAY)
        .filter(|day| days.bits() & day_bit(*day) != 0)
        .collect()
} // End of fn weekday_numbers.

/// A core error rendered through its message.
fn core_error(state: &GuiState, failure: &dyn candor_os::ToMessage) -> GuiError {
    GuiError::new(&state.text, failure)
} // End of fn core_error.

/// The error `id` without arguments.
fn id_error(state: &GuiState, id: &'static str) -> GuiError {
    GuiError::from_message(&state.text, &Message::new(id))
} // End of fn id_error.

/// The error `id` naming the settings file.
fn path_error(state: &GuiState, id: &'static str, path: &Path) -> GuiError {
    let shown: String = path.to_string_lossy().into_owned();
    let message = Message::new(id).with_arg("path", shown);

    GuiError::from_message(&state.text, &message)
} // End of fn path_error.
