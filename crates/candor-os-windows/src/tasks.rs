//! [`WindowsTaskStore`]: scheduled tasks through Task Scheduler 2.0 COM (`ITaskService`,
//! `ITaskFolder`, `IRegisteredTask`); `put_Enabled` takes a VARIANT_BOOL (-1 true, 0 false).
//!
//! The listing walks every folder from `\` with `TASK_ENUM_HIDDEN`, at most
//! [`MAX_FOLDER_DEPTH`] levels deep; a folder (or a task in it) that cannot be read is named in
//! [`TaskListing::unreadable_folders`]. Own tasks ([`candor_os::OWN_TASK_FOLDERS`]) are
//! registered for the current user with an interactive token, run level LUA (least privilege)
//! and no stored user or password, with a daily or weekly calendar trigger when the spec has a
//! schedule (none: started on demand); any other path is refused before a COM call. Settings
//! are written explicitly: enabled, not hidden, demand start allowed, no catch-up run of a
//! missed start, a new instance ignored while one runs, and Task Scheduler's own 72-hour run
//! limit. Deleting an own task also deletes its own folders once they are empty, never a
//! folder outside them.

use std::ffi::OsStr;
use std::mem::ManuallyDrop;
use std::os::windows::ffi::OsStrExt;

use candor_os::{
    CancelToken, OsError, OsErrorKind, OsOperation, OsTarget, OwnTaskSpec, ScheduledTaskInfo,
    TaskAction, TaskListing, TaskPath, TaskSchedule, TaskState, TaskStore, TaskTriggerKind,
    TimeOfDay, WideText,
};
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{
    IAction, IActionCollection, IDailyTrigger, IExecAction, IPrincipal, IRegisteredTask,
    IRegisteredTaskCollection, IRegistrationInfo, ITaskDefinition, ITaskFolder,
    ITaskFolderCollection, ITaskService, ITaskSettings, ITrigger, ITriggerCollection,
    IWeeklyTrigger, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_CREATE_OR_UPDATE, TASK_ENUM_HIDDEN,
    TASK_INSTANCES_IGNORE_NEW, TASK_INSTANCES_POLICY, TASK_LOGON_INTERACTIVE_TOKEN,
    TASK_LOGON_TYPE, TASK_RUNLEVEL_LUA, TASK_RUNLEVEL_TYPE, TASK_TRIGGER_BOOT, TASK_TRIGGER_DAILY,
    TASK_TRIGGER_EVENT, TASK_TRIGGER_IDLE, TASK_TRIGGER_LOGON, TASK_TRIGGER_MONTHLY,
    TASK_TRIGGER_MONTHLYDOW, TASK_TRIGGER_SESSION_STATE_CHANGE, TASK_TRIGGER_TIME,
    TASK_TRIGGER_TYPE2, TASK_TRIGGER_WEEKLY, TaskScheduler,
};
use windows::Win32::System::Variant::{VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_I4};
use windows::core::{BSTR, Interface};

use crate::com::ComApartment;
use crate::error::{from_windows, win32_from_hresult};

/// The deepest folder level the listing descends to (the root is level 0).
pub const MAX_FOLDER_DEPTH: usize = 32;

/// The UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// No flags.
const NO_FLAGS: i32 = 0;

/// The author written on Candor's own tasks.
const OWN_TASK_AUTHOR: &str = "Candor";

/// `ERROR_FILE_NOT_FOUND` and `ERROR_PATH_NOT_FOUND`, as carried in an HRESULT.
const NOT_FOUND_CODES: [u32; 2] = [2, 3];

/// The date of every own trigger's start boundary (local time, no zone): a past date, so the
/// trigger is active from registration; with `StartWhenAvailable` off, registering never
/// starts a "missed" run.
const TRIGGER_START_DATE: &str = "2025-01-01";

/// A daily trigger runs every day.
const DAYS_INTERVAL: i16 = 1;

/// A weekly trigger runs every week.
const WEEKS_INTERVAL: i16 = 1;

/// The longest run of an own task: Task Scheduler's own default, written explicitly.
const EXECUTION_TIME_LIMIT: &str = "PT72H";

/// Every value Candor writes into an own task's definition, computed without COM so it is
/// tested without registering anything.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnDefinition {
    /// Always the interactive token (runs only while the user is signed in; no password).
    logon_type: TASK_LOGON_TYPE,
    /// Always LUA (least privilege, never "highest").
    run_level: TASK_RUNLEVEL_TYPE,
    /// The calendar trigger, or `None` for a task started on demand.
    trigger: Option<TriggerValues>,
    /// The settings.
    settings: SettingsValues,
} // End of struct OwnDefinition.

/// A calendar trigger's values.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TriggerValues {
    /// `IDailyTrigger` every [`DAYS_INTERVAL`] days.
    Daily {
        /// `YYYY-MM-DDTHH:MM:SS`, local time.
        start_boundary: String,
    },
    /// `IWeeklyTrigger` every [`WEEKS_INTERVAL`] weeks.
    Weekly {
        /// `YYYY-MM-DDTHH:MM:SS`, local time.
        start_boundary: String,
        /// The `DaysOfWeek` bits (Sunday = 1 ... Saturday = 64).
        days_of_week: i16,
    },
} // End of enum TriggerValues.

/// The `ITaskSettings` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SettingsValues {
    /// The task is enabled.
    enabled: bool,
    /// The task shows in Task Scheduler.
    hidden: bool,
    /// The user may start it by hand.
    allow_demand_start: bool,
    /// A missed start is not run later.
    start_when_available: bool,
    /// A start while an instance runs is ignored.
    multiple_instances: TASK_INSTANCES_POLICY,
} // End of struct SettingsValues.

/// The Windows task store.
#[derive(Debug, Clone, Default)]
pub struct WindowsTaskStore;

impl WindowsTaskStore {
    /// A store over the local Task Scheduler.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.

    /// True when the own folder `folder` (such as `\CandorTest`) exists; used by tests to check
    /// that [`TaskStore::delete_own`] removed an emptied folder.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListTasks`: `Unsupported` for a folder outside
    /// [`candor_os::OWN_TASK_FOLDERS`], else the COM error.
    pub fn own_folder_exists(&self, folder: &WideText) -> Result<bool, OsError> {
        let operation = OsOperation::ListTasks;
        let target: OsTarget = task_target(folder);
        let is_own = is_own_folder(folder.units());

        if !is_own {
            return Err(OsError::new(operation, target, OsErrorKind::Unsupported));
        } // End of if not own.

        let scheduler = Scheduler::connect(operation, &target)?;

        match scheduler.folder(folder.units()) {
            Ok(_) => Ok(true),
            Err(error) if is_not_found(&error) => Ok(false),
            Err(error) => Err(from_windows(operation, target, &error)),
        } // End of match folder.
    } // End of fn own_folder_exists.
} // End of impl WindowsTaskStore.

impl TaskStore for WindowsTaskStore {
    fn tasks(&self, cancel: &CancelToken) -> Result<TaskListing, OsError> {
        let operation = OsOperation::ListTasks;
        let target = OsTarget::Task(String::from("\\"));
        let scheduler = Scheduler::connect(operation, &target)?;
        let root: ITaskFolder = scheduler
            .folder(&[BACKSLASH])
            .map_err(|error| from_windows(operation, target, &error))?;
        let mut listing = TaskListing::default();

        walk_folder(&root, 0, &mut listing, cancel)?;
        Ok(listing)
    } // End of fn tasks.

    fn state(&self, path: &TaskPath) -> Result<TaskState, OsError> {
        let operation = OsOperation::ListTasks;
        let target: OsTarget = task_target(&path.0);
        let scheduler = Scheduler::connect(operation, &target)?;
        let task: IRegisteredTask = scheduler
            .task(path.0.units())
            .map_err(|error| from_windows(operation, target.clone(), &error))?;
        // SAFETY: `task` is a live registered task; the call only reads its state.
        let enabled: VARIANT_BOOL =
            unsafe { task.Enabled() }.map_err(|error| from_windows(operation, target, &error))?;

        Ok(state_of(enabled))
    } // End of fn state.

    fn set_state(&self, path: &TaskPath, state: TaskState) -> Result<(), OsError> {
        let operation = OsOperation::ChangeTask;
        let target: OsTarget = task_target(&path.0);
        let scheduler = Scheduler::connect(operation, &target)?;
        let task: IRegisteredTask = scheduler
            .task(path.0.units())
            .map_err(|error| from_windows(operation, target.clone(), &error))?;
        let enabled: VARIANT_BOOL = variant_bool(state);

        // SAFETY: `task` is a live registered task; `put_Enabled` takes a VARIANT_BOOL by value.
        unsafe { task.SetEnabled(enabled) }.map_err(|error| from_windows(operation, target, &error))
    } // End of fn set_state.

    fn register_own(&self, spec: &OwnTaskSpec) -> Result<(), OsError> {
        let operation = OsOperation::RegisterTask;
        let target: OsTarget = task_target(&spec.path.0);
        let parts: TaskParts = own_task_parts(&spec.path, operation)?;
        let is_relative = !spec.program.is_absolute();

        if is_relative {
            return Err(OsError::new(operation, target, OsErrorKind::InvalidData));
        } // End of if is_relative.

        let to_error =
            |error: windows::core::Error| from_windows(operation, target.clone(), &error);
        let scheduler = Scheduler::connect(operation, &target)?;
        let folder: ITaskFolder = scheduler
            .folder_or_create(&parts.folder)
            .map_err(to_error)?;
        let existing: ExistingTask = existing_task(&folder, &parts.name).map_err(to_error)?;
        let is_foreign = existing == ExistingTask::Foreign;

        if is_foreign {
            return Err(OsError::new(operation, target, OsErrorKind::Unsupported));
        } // End of if is_foreign.

        let definition: ITaskDefinition = scheduler.new_definition().map_err(to_error)?;
        let program: Vec<u16> = os_units(spec.program.as_os_str());
        let values: OwnDefinition = own_definition(spec.schedule);

        describe_own_task(&definition, &values, &program, spec.arguments.units())
            .map_err(to_error)?;
        register_definition(&folder, &parts.name, &definition).map_err(to_error)
    } // End of fn register_own.

    fn delete_own(&self, path: &TaskPath) -> Result<(), OsError> {
        let operation = OsOperation::RegisterTask;
        let target: OsTarget = task_target(&path.0);
        let parts: TaskParts = own_task_parts(path, operation)?;
        let to_error =
            |error: windows::core::Error| from_windows(operation, target.clone(), &error);
        let scheduler = Scheduler::connect(operation, &target)?;
        let folder: ITaskFolder = match scheduler.folder(&parts.folder) {
            Ok(found) => found,
            Err(error) if is_not_found(&error) => return Ok(()),
            Err(error) => return Err(to_error(error)),
        }; // End of match folder.
        let existing: ExistingTask = existing_task(&folder, &parts.name).map_err(to_error)?;

        match existing {
            ExistingTask::Absent => {}
            ExistingTask::Foreign => {
                return Err(OsError::new(operation, target, OsErrorKind::Unsupported));
            }
            ExistingTask::Own => delete_task(&folder, &parts.name).map_err(to_error)?,
        } // End of match existing.

        drop(folder);
        scheduler
            .remove_empty_own_folders(&parts.folder)
            .map_err(to_error)
    } // End of fn delete_own.
} // End of impl TaskStore for WindowsTaskStore.

/// A connected Task Scheduler service on the current thread. The service is declared first so
/// it is released before the COM apartment guard.
struct Scheduler {
    /// The connected service.
    service: ITaskService,
    /// Keeps COM initialized while the service lives.
    _apartment: ComApartment,
} // End of struct Scheduler.

impl Scheduler {
    /// Enters COM, creates the service and connects to the local machine as the current user.
    fn connect(operation: OsOperation, target: &OsTarget) -> Result<Self, OsError> {
        let to_error =
            |error: windows::core::Error| from_windows(operation, target.clone(), &error);
        let apartment: ComApartment = ComApartment::enter().map_err(to_error)?;
        // SAFETY: `TaskScheduler` is the class id of the in-process Task Scheduler service; no
        // outer object; COM is initialized on this thread by `apartment`.
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
                .map_err(to_error)?;
        let empty = VARIANT::default();

        // SAFETY: four empty VARIANTs (VT_EMPTY, nothing to free) mean the local machine and
        // the current user; they outlive the call.
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(to_error)?;

        Ok(Self {
            service,
            _apartment: apartment,
        })
    } // End of fn connect.

    /// The folder at the full path `path` (such as `\` or `\CandorTest`).
    fn folder(&self, path: &[u16]) -> windows::core::Result<ITaskFolder> {
        let folder_path = BSTR::from_wide(path);

        // SAFETY: the service is connected and `folder_path` is a valid BSTR alive for the call.
        unsafe { self.service.GetFolder(&folder_path) }
    } // End of fn folder.

    /// The registered task at the full path `path`.
    fn task(&self, path: &[u16]) -> windows::core::Result<IRegisteredTask> {
        let root: ITaskFolder = self.folder(&[BACKSLASH])?;
        let task_path = BSTR::from_wide(path);

        // SAFETY: `root` is a live folder and `task_path` a valid BSTR alive for the call.
        unsafe { root.GetTask(&task_path) }
    } // End of fn task.

    /// The folder at `path`, created below the root when missing.
    fn folder_or_create(&self, path: &[u16]) -> windows::core::Result<ITaskFolder> {
        match self.folder(path) {
            Ok(found) => Ok(found),
            Err(error) if is_not_found(&error) => {
                let root: ITaskFolder = self.folder(&[BACKSLASH])?;
                let relative = BSTR::from_wide(relative_to_root(path));
                let no_security = VARIANT::default();

                // SAFETY: `root` is a live folder; `relative` is a valid BSTR and
                // `no_security` an empty VARIANT (default security), both alive for the call.
                unsafe { root.CreateFolder(&relative, &no_security) }
            }
            Err(error) => Err(error),
        } // End of match folder.
    } // End of fn folder_or_create.

    /// A new, empty task definition.
    fn new_definition(&self) -> windows::core::Result<ITaskDefinition> {
        // SAFETY: the service is connected; flags must be 0.
        unsafe { self.service.NewTask(0) }
    } // End of fn new_definition.

    /// Deletes `folder` and then each own parent folder while they are empty, stopping at the
    /// first non-empty or missing one and never above the own root folder.
    fn remove_empty_own_folders(&self, folder: &[u16]) -> windows::core::Result<()> {
        let root: ITaskFolder = self.folder(&[BACKSLASH])?;

        for candidate in own_folder_chain(folder) {
            let opened: ITaskFolder = match self.folder(&candidate) {
                Ok(found) => found,
                Err(error) if is_not_found(&error) => continue,
                Err(error) => return Err(error),
            }; // End of match folder.
            let is_empty: bool = folder_is_empty(&opened)?;

            if !is_empty {
                break;
            } // End of if not empty.

            drop(opened);

            let relative = BSTR::from_wide(relative_to_root(&candidate));

            // SAFETY: `root` is a live folder and `relative` a valid BSTR alive for the call;
            // the folder is an own folder checked empty just above.
            unsafe { root.DeleteFolder(&relative, NO_FLAGS) }?;
        } // End of for candidate.

        Ok(())
    } // End of fn remove_empty_own_folders.
} // End of impl Scheduler.

/// The folder and task name of an own task path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskParts {
    /// The folder's full path (such as `\CandorTest`).
    folder: Vec<u16>,
    /// The task name.
    name: Vec<u16>,
} // End of struct TaskParts.

/// Splits an own task path, refusing (`Unsupported`) a path outside the own folders and
/// (`InvalidData`) one with a NUL unit or no task name; no COM call is made before this.
fn own_task_parts(path: &TaskPath, operation: OsOperation) -> Result<TaskParts, OsError> {
    let target: OsTarget = task_target(&path.0);
    let is_own = path.is_own();

    if !is_own {
        return Err(OsError::new(operation, target, OsErrorKind::Unsupported));
    } // End of if not own.

    split_task_path(path.0.units())
        .ok_or_else(|| OsError::new(operation, target, OsErrorKind::InvalidData))
} // End of fn own_task_parts.

/// `\folder\...\name` split at the last backslash; `None` for a NUL unit, a missing leading
/// backslash, an empty name or the root folder.
fn split_task_path(units: &[u16]) -> Option<TaskParts> {
    let has_nul = units.contains(&0);
    let starts_at_root = units.first() == Some(&BACKSLASH);
    let last: usize = units.iter().rposition(|unit| *unit == BACKSLASH)?;
    let folder: &[u16] = units.get(..last)?;
    let name: &[u16] = units.get(last.saturating_add(1)..)?;
    let is_valid = !has_nul && starts_at_root && !folder.is_empty() && !name.is_empty();

    is_valid.then(|| TaskParts {
        folder: folder.to_vec(),
        name: name.to_vec(),
    })
} // End of fn split_task_path.

/// The own folder chain of `folder`, deepest first: `\CandorTest\a\b` gives `\CandorTest\a\b`,
/// `\CandorTest\a`, `\CandorTest`. Empty when `folder` is not inside an own folder.
fn own_folder_chain(folder: &[u16]) -> Vec<Vec<u16>> {
    let is_own = is_own_folder(folder);

    if !is_own {
        return Vec::new();
    } // End of if not own.

    let names: Vec<&[u16]> = folder
        .split(|unit| *unit == BACKSLASH)
        .filter(|name| !name.is_empty())
        .collect();

    (1..=names.len())
        .rev()
        .map(|depth| folder_path_of(names.get(..depth).unwrap_or_default()))
        .collect()
} // End of fn own_folder_chain.

/// `\a\b` from the names `a`, `b`.
fn folder_path_of(names: &[&[u16]]) -> Vec<u16> {
    let mut path: Vec<u16> = Vec::new();

    for name in names {
        path.push(BACKSLASH);
        path.extend_from_slice(name);
    } // End of for name.

    path
} // End of fn folder_path_of.

/// True when `folder` is an own root folder (`\Candor`, `\CandorTest`) or inside one.
fn is_own_folder(folder: &[u16]) -> bool {
    let mut probe: Vec<u16> = folder.to_vec();

    probe.push(BACKSLASH);
    probe.push(u16::from(b'x'));

    TaskPath(WideText::from_units(probe)).is_own()
} // End of fn is_own_folder.

/// `path` without its leading backslash (folder names relative to the root folder).
fn relative_to_root(path: &[u16]) -> &[u16] {
    path.strip_prefix(&[BACKSLASH]).unwrap_or(path)
} // End of fn relative_to_root.

/// The values of an own task's definition for `schedule`.
fn own_definition(schedule: Option<TaskSchedule>) -> OwnDefinition {
    OwnDefinition {
        logon_type: TASK_LOGON_INTERACTIVE_TOKEN,
        run_level: TASK_RUNLEVEL_LUA,
        trigger: schedule.map(trigger_values),
        settings: SettingsValues {
            enabled: true,
            hidden: false,
            allow_demand_start: true,
            start_when_available: false,
            multiple_instances: TASK_INSTANCES_IGNORE_NEW,
        },
    }
} // End of fn own_definition.

/// The calendar trigger of `schedule`.
fn trigger_values(schedule: TaskSchedule) -> TriggerValues {
    match schedule {
        TaskSchedule::Daily { at } => TriggerValues::Daily {
            start_boundary: start_boundary(at),
        },
        TaskSchedule::Weekly { days, at } => TriggerValues::Weekly {
            start_boundary: start_boundary(at),
            days_of_week: i16::from(days.bits()),
        },
    } // End of match schedule.
} // End of fn trigger_values.

/// `2025-01-01THH:MM:00` (local time) for `at`.
fn start_boundary(at: TimeOfDay) -> String {
    format!(
        "{TRIGGER_START_DATE}T{:02}:{:02}:00",
        at.hour(),
        at.minute()
    )
} // End of fn start_boundary.

/// Fills a new definition from `values`: author, principal, settings, the trigger (if any)
/// and one exec action.
fn describe_own_task(
    definition: &ITaskDefinition,
    values: &OwnDefinition,
    program: &[u16],
    arguments: &[u16],
) -> windows::core::Result<()> {
    set_author(definition)?;
    set_principal(definition, values)?;
    set_settings(definition, values.settings)?;

    if let Some(trigger) = &values.trigger {
        add_trigger(definition, trigger)?;
    } // End of if let trigger.

    add_exec_action(definition, program, arguments)
} // End of fn describe_own_task.

/// Writes [`OWN_TASK_AUTHOR`] as the author.
fn set_author(definition: &ITaskDefinition) -> windows::core::Result<()> {
    // SAFETY: `definition` is a live task definition; the call returns its registration info.
    let registration: IRegistrationInfo = unsafe { definition.RegistrationInfo() }?;
    let author = BSTR::from(OWN_TASK_AUTHOR);

    // SAFETY: `author` is a valid BSTR alive for the call.
    unsafe { registration.SetAuthor(&author) }
} // End of fn set_author.

/// Writes the logon type and run level (no user id and no password are ever set).
fn set_principal(
    definition: &ITaskDefinition,
    values: &OwnDefinition,
) -> windows::core::Result<()> {
    // SAFETY: `definition` is a live task definition; the call returns its principal.
    let principal: IPrincipal = unsafe { definition.Principal() }?;

    // SAFETY: a valid TASK_LOGON_TYPE constant passed by value.
    unsafe { principal.SetLogonType(values.logon_type) }?;
    // SAFETY: a valid TASK_RUNLEVEL_TYPE constant passed by value.
    unsafe { principal.SetRunLevel(values.run_level) }
} // End of fn set_principal.

/// Writes the settings, the run limit included.
fn set_settings(definition: &ITaskDefinition, values: SettingsValues) -> windows::core::Result<()> {
    // SAFETY: `definition` is a live task definition; the call returns its settings.
    let settings: ITaskSettings = unsafe { definition.Settings() }?;
    let time_limit = BSTR::from(EXECUTION_TIME_LIMIT);

    // SAFETY: a VARIANT_BOOL passed by value.
    unsafe { settings.SetEnabled(variant_flag(values.enabled)) }?;
    // SAFETY: a VARIANT_BOOL passed by value.
    unsafe { settings.SetHidden(variant_flag(values.hidden)) }?;
    // SAFETY: a VARIANT_BOOL passed by value.
    unsafe { settings.SetAllowDemandStart(variant_flag(values.allow_demand_start)) }?;
    // SAFETY: a VARIANT_BOOL passed by value.
    unsafe { settings.SetStartWhenAvailable(variant_flag(values.start_when_available)) }?;
    // SAFETY: a valid TASK_INSTANCES_POLICY constant passed by value.
    unsafe { settings.SetMultipleInstances(values.multiple_instances) }?;
    // SAFETY: `time_limit` is a valid BSTR (an ISO 8601 duration) alive for the call.
    unsafe { settings.SetExecutionTimeLimit(&time_limit) }
} // End of fn set_settings.

/// Adds the daily or weekly calendar trigger.
fn add_trigger(definition: &ITaskDefinition, trigger: &TriggerValues) -> windows::core::Result<()> {
    // SAFETY: `definition` is a live task definition; the call returns its trigger list.
    let triggers: ITriggerCollection = unsafe { definition.Triggers() }?;

    match trigger {
        TriggerValues::Daily { start_boundary } => {
            // SAFETY: TASK_TRIGGER_DAILY is a valid trigger type.
            let created: ITrigger = unsafe { triggers.Create(TASK_TRIGGER_DAILY) }?;
            let daily: IDailyTrigger = created.cast()?;

            set_start_boundary(&created, start_boundary)?;
            // SAFETY: a positive day interval passed by value.
            unsafe { daily.SetDaysInterval(DAYS_INTERVAL) }
        }
        TriggerValues::Weekly {
            start_boundary,
            days_of_week,
        } => {
            // SAFETY: TASK_TRIGGER_WEEKLY is a valid trigger type.
            let created: ITrigger = unsafe { triggers.Create(TASK_TRIGGER_WEEKLY) }?;
            let weekly: IWeeklyTrigger = created.cast()?;

            set_start_boundary(&created, start_boundary)?;
            // SAFETY: non-empty DaysOfWeek bits below 0x80 passed by value.
            unsafe { weekly.SetDaysOfWeek(*days_of_week) }?;
            // SAFETY: a positive week interval passed by value.
            unsafe { weekly.SetWeeksInterval(WEEKS_INTERVAL) }
        }
    } // End of match trigger.
} // End of fn add_trigger.

/// Writes a trigger's start boundary.
fn set_start_boundary(trigger: &ITrigger, start_boundary: &str) -> windows::core::Result<()> {
    let start = BSTR::from(start_boundary);

    // SAFETY: `trigger` is a live trigger and `start` a valid BSTR alive for the call.
    unsafe { trigger.SetStartBoundary(&start) }
} // End of fn set_start_boundary.

/// Adds the one exec action: `program` with `arguments` passed verbatim.
fn add_exec_action(
    definition: &ITaskDefinition,
    program: &[u16],
    arguments: &[u16],
) -> windows::core::Result<()> {
    // SAFETY: `definition` is a live task definition; the call returns its action list.
    let actions: IActionCollection = unsafe { definition.Actions() }?;
    // SAFETY: TASK_ACTION_EXEC is a valid action type.
    let action: IAction = unsafe { actions.Create(TASK_ACTION_EXEC) }?;
    let exec: IExecAction = action.cast()?;
    let program_text = BSTR::from_wide(program);
    let arguments_text = BSTR::from_wide(arguments);

    // SAFETY: `program_text` is a valid BSTR alive for the call.
    unsafe { exec.SetPath(&program_text) }?;
    // SAFETY: `arguments_text` is a valid BSTR alive for the call.
    unsafe { exec.SetArguments(&arguments_text) }
} // End of fn add_exec_action.

/// Whether a task name in one of Candor's folders is free, Candor's own or someone else's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingTask {
    /// No task has the name.
    Absent,
    /// A task with the name was registered by Candor ([`OWN_TASK_AUTHOR`]).
    Own,
    /// A task with the name has another author: Candor never replaces or deletes it.
    Foreign,
} // End of enum ExistingTask.

/// Reads the task `name` of `folder` and says whose it is, by its registration author.
fn existing_task(folder: &ITaskFolder, name: &[u16]) -> windows::core::Result<ExistingTask> {
    let task_name = BSTR::from_wide(name);
    // SAFETY: `folder` is a live task folder and `task_name` a valid BSTR alive for the call.
    let found = unsafe { folder.GetTask(&task_name) };
    let task: IRegisteredTask = match found {
        Ok(task) => task,
        Err(error) if is_not_found(&error) => return Ok(ExistingTask::Absent),
        Err(error) => return Err(error),
    }; // End of match found.
    // SAFETY: `task` is a live registered task; the call returns its definition.
    let definition: ITaskDefinition = unsafe { task.Definition() }?;
    let author: Option<WideText> = definition_author(&definition)?;
    let own_author = WideText::from_str_units(OWN_TASK_AUTHOR);
    let is_own = author.as_ref() == Some(&own_author);

    Ok(if is_own {
        ExistingTask::Own
    } else {
        ExistingTask::Foreign
    })
} // End of fn existing_task.

/// Deletes the task `name` of `folder`; a task already gone is not an error.
fn delete_task(folder: &ITaskFolder, name: &[u16]) -> windows::core::Result<()> {
    let task_name = BSTR::from_wide(name);

    // SAFETY: `folder` is a live task folder and `task_name` a valid BSTR alive for the call.
    let deleted = unsafe { folder.DeleteTask(&task_name, NO_FLAGS) };

    match deleted {
        Err(error) if !is_not_found(&error) => Err(error),
        _ => Ok(()),
    } // End of match deleted.
} // End of fn delete_task.

/// Registers `definition` as `name` in `folder` for the current user (interactive token),
/// replacing a task of the same name (the caller has checked that it is Candor's own).
fn register_definition(
    folder: &ITaskFolder,
    name: &[u16],
    definition: &ITaskDefinition,
) -> windows::core::Result<()> {
    let task_name = BSTR::from_wide(name);
    let empty = VARIANT::default();

    // SAFETY: `folder` and `definition` are live; `task_name` is a valid BSTR; the empty
    // VARIANTs (no user, no password, default security) outlive the call.
    let registered: IRegisteredTask = unsafe {
        folder.RegisterTaskDefinition(
            &task_name,
            definition,
            TASK_CREATE_OR_UPDATE.0,
            &empty,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )
    }?;

    drop(registered);
    Ok(())
} // End of fn register_definition.

/// Lists the tasks of `folder` and, below [`MAX_FOLDER_DEPTH`], of its subfolders.
fn walk_folder(
    folder: &ITaskFolder,
    depth: usize,
    listing: &mut TaskListing,
    cancel: &CancelToken,
) -> Result<(), OsError> {
    check_cancel(cancel)?;

    let path: WideText = folder_path(folder);
    let read_all: bool = list_folder_tasks(folder, &mut listing.tasks, cancel)?;

    if !read_all {
        push_once(&mut listing.unreadable_folders, path.clone());
    } // End of if not read_all.

    let is_too_deep = depth >= MAX_FOLDER_DEPTH;

    if is_too_deep {
        push_once(&mut listing.unreadable_folders, path);
        return Ok(());
    } // End of if is_too_deep.

    // SAFETY: `folder` is a live task folder; flags must be 0.
    let children: ITaskFolderCollection = match unsafe { folder.GetFolders(NO_FLAGS) } {
        Ok(found) => found,
        Err(_) => {
            // The subfolders cannot be listed: the folder is named as unreadable.
            push_once(&mut listing.unreadable_folders, path);
            return Ok(());
        }
    }; // End of match GetFolders.
    // SAFETY: `children` is a live collection; the call reads its count.
    let Ok(count) = (unsafe { children.Count() }) else {
        // The subfolders cannot be counted: the folder is named as unreadable, so the
        // missing subtree is reported rather than silently left out.
        push_once(&mut listing.unreadable_folders, path);
        return Ok(());
    }; // End of let-else count.

    for index in 1..=count {
        let item: VARIANT = index_variant(index);
        // SAFETY: `children` is live and `item` a VT_I4 index (1-based) alive for the call.
        let child: Option<ITaskFolder> = unsafe { children.get_Item(&item) }.ok();

        match child {
            Some(found) => walk_folder(&found, depth.saturating_add(1), listing, cancel)?,
            None => push_once(&mut listing.unreadable_folders, path.clone()),
        } // End of match child.
    } // End of for index.

    Ok(())
} // End of fn walk_folder.

/// Appends every readable task of `folder` (hidden ones included) to `tasks`; false when the
/// folder or one of its tasks could not be read.
fn list_folder_tasks(
    folder: &ITaskFolder,
    tasks: &mut Vec<ScheduledTaskInfo>,
    cancel: &CancelToken,
) -> Result<bool, OsError> {
    // SAFETY: `folder` is a live task folder; TASK_ENUM_HIDDEN is a valid flag.
    let Ok(collection) = (unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) }) else {
        return Ok(false);
    }; // End of let-else collection.
    let collection: IRegisteredTaskCollection = collection;
    // SAFETY: `collection` is a live collection; the call reads its count.
    let Ok(count) = (unsafe { collection.Count() }) else {
        // The tasks cannot be counted: the caller names the folder as unreadable.
        return Ok(false);
    }; // End of let-else count.
    let mut read_all = true;

    for index in 1..=count {
        check_cancel(cancel)?;

        let item: VARIANT = index_variant(index);
        // SAFETY: `collection` is live and `item` a VT_I4 index (1-based) alive for the call.
        let task: Option<IRegisteredTask> = unsafe { collection.get_Item(&item) }.ok();
        let info: Option<ScheduledTaskInfo> = task.and_then(|found| task_info(&found).ok());

        match info {
            Some(found) => tasks.push(found),
            None => read_all = false,
        } // End of match info.
    } // End of for index.

    Ok(read_all)
} // End of fn list_folder_tasks.

/// One task's path, state, hidden flag, author, exec actions and trigger kinds.
fn task_info(task: &IRegisteredTask) -> windows::core::Result<ScheduledTaskInfo> {
    // SAFETY: `task` is a live registered task; the call returns its path.
    let path: BSTR = unsafe { task.Path() }?;
    // SAFETY: `task` is a live registered task; the call reads its state.
    let enabled: VARIANT_BOOL = unsafe { task.Enabled() }?;
    // SAFETY: `task` is a live registered task; the call returns its definition.
    let definition: ITaskDefinition = unsafe { task.Definition() }?;
    let hidden: bool = definition_hidden(&definition)?;
    let author: Option<WideText> = definition_author(&definition)?;
    let actions: Vec<TaskAction> = exec_actions(&definition)?;
    let triggers: Vec<TaskTriggerKind> = trigger_kinds(&definition)?;

    Ok(ScheduledTaskInfo {
        path: TaskPath(bstr_text(&path)),
        state: state_of(enabled),
        hidden,
        author,
        actions,
        triggers,
    })
} // End of fn task_info.

/// `ITaskSettings::Hidden`.
fn definition_hidden(definition: &ITaskDefinition) -> windows::core::Result<bool> {
    // SAFETY: `definition` is live; the call returns its settings.
    let settings: ITaskSettings = unsafe { definition.Settings() }?;
    let mut hidden: VARIANT_BOOL = VARIANT_FALSE;

    // SAFETY: `hidden` is a valid out pointer for the call.
    unsafe { settings.Hidden(&raw mut hidden) }?;

    Ok(hidden.0 != 0)
} // End of fn definition_hidden.

/// `IRegistrationInfo::Author`; `None` when empty.
fn definition_author(definition: &ITaskDefinition) -> windows::core::Result<Option<WideText>> {
    // SAFETY: `definition` is live; the call returns its registration info.
    let registration: IRegistrationInfo = unsafe { definition.RegistrationInfo() }?;
    let mut author = BSTR::new();

    // SAFETY: `author` is an empty BSTR the call replaces (nothing leaks); valid out pointer.
    unsafe { registration.Author(&raw mut author) }?;

    let text: WideText = bstr_text(&author);

    Ok((!text.is_empty()).then_some(text))
} // End of fn definition_author.

/// The exec actions (other action kinds are skipped).
fn exec_actions(definition: &ITaskDefinition) -> windows::core::Result<Vec<TaskAction>> {
    // SAFETY: `definition` is live; the call returns its action list.
    let actions: IActionCollection = unsafe { definition.Actions() }?;
    let mut count: i32 = 0;

    // SAFETY: `count` is a valid out pointer for the call.
    unsafe { actions.Count(&raw mut count) }?;

    let mut found: Vec<TaskAction> = Vec::new();

    for index in 1..=count {
        // SAFETY: `actions` is live and `index` is within 1..=count.
        let action: IAction = unsafe { actions.get_Item(index) }?;
        let mut kind = TASK_ACTION_TYPE::default();

        // SAFETY: `kind` is a valid out pointer for the call.
        unsafe { action.Type(&raw mut kind) }?;

        let is_exec = kind == TASK_ACTION_EXEC;

        if is_exec {
            found.push(exec_action(&action)?);
        } // End of if is_exec.
    } // End of for index.

    Ok(found)
} // End of fn exec_actions.

/// One exec action's program and arguments.
fn exec_action(action: &IAction) -> windows::core::Result<TaskAction> {
    let exec: IExecAction = action.cast()?;
    let mut program = BSTR::new();
    let mut arguments = BSTR::new();

    // SAFETY: `program` is an empty BSTR the call replaces; valid out pointer.
    unsafe { exec.Path(&raw mut program) }?;
    // SAFETY: `arguments` is an empty BSTR the call replaces; valid out pointer.
    unsafe { exec.Arguments(&raw mut arguments) }?;

    let argument_text: WideText = bstr_text(&arguments);

    Ok(TaskAction {
        program: bstr_text(&program),
        arguments: (!argument_text.is_empty()).then_some(argument_text),
    })
} // End of fn exec_action.

/// The kinds of every trigger.
fn trigger_kinds(definition: &ITaskDefinition) -> windows::core::Result<Vec<TaskTriggerKind>> {
    // SAFETY: `definition` is live; the call returns its trigger list.
    let triggers: ITriggerCollection = unsafe { definition.Triggers() }?;
    let mut count: i32 = 0;

    // SAFETY: `count` is a valid out pointer for the call.
    unsafe { triggers.Count(&raw mut count) }?;

    let mut kinds: Vec<TaskTriggerKind> = Vec::new();

    for index in 1..=count {
        // SAFETY: `triggers` is live and `index` is within 1..=count.
        let trigger: ITrigger = unsafe { triggers.get_Item(index) }?;
        let mut kind = TASK_TRIGGER_TYPE2::default();

        // SAFETY: `kind` is a valid out pointer for the call.
        unsafe { trigger.Type(&raw mut kind) }?;

        kinds.push(trigger_kind(kind));
    } // End of for index.

    Ok(kinds)
} // End of fn trigger_kinds.

/// True when `folder` holds no task (hidden ones included) and no subfolder.
fn folder_is_empty(folder: &ITaskFolder) -> windows::core::Result<bool> {
    // SAFETY: `folder` is live; TASK_ENUM_HIDDEN is a valid flag.
    let tasks: IRegisteredTaskCollection = unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) }?;
    // SAFETY: `tasks` is live; the call reads its count.
    let task_count: i32 = unsafe { tasks.Count() }?;
    // SAFETY: `folder` is live; flags must be 0.
    let children: ITaskFolderCollection = unsafe { folder.GetFolders(NO_FLAGS) }?;
    // SAFETY: `children` is live; the call reads its count.
    let folder_count: i32 = unsafe { children.Count() }?;

    Ok(task_count == 0 && folder_count == 0)
} // End of fn folder_is_empty.

/// The folder's path (`?` when it cannot be read).
fn folder_path(folder: &ITaskFolder) -> WideText {
    // SAFETY: `folder` is live; the call returns its path.
    let path: Option<BSTR> = unsafe { folder.Path() }.ok();

    path.map_or_else(|| WideText::from("?"), |found| bstr_text(&found))
} // End of fn folder_path.

/// The trigger kind of a `TASK_TRIGGER_TYPE2`.
fn trigger_kind(kind: TASK_TRIGGER_TYPE2) -> TaskTriggerKind {
    let schedules: [TASK_TRIGGER_TYPE2; 5] = [
        TASK_TRIGGER_TIME,
        TASK_TRIGGER_DAILY,
        TASK_TRIGGER_WEEKLY,
        TASK_TRIGGER_MONTHLY,
        TASK_TRIGGER_MONTHLYDOW,
    ];
    let is_schedule = schedules.contains(&kind);
    let is_event = kind == TASK_TRIGGER_EVENT || kind == TASK_TRIGGER_SESSION_STATE_CHANGE;

    if kind == TASK_TRIGGER_LOGON {
        TaskTriggerKind::Logon
    } else if kind == TASK_TRIGGER_BOOT {
        TaskTriggerKind::Boot
    } else if is_schedule {
        TaskTriggerKind::Schedule
    } else if kind == TASK_TRIGGER_IDLE {
        TaskTriggerKind::Idle
    } else if is_event {
        TaskTriggerKind::Event
    } else {
        TaskTriggerKind::Other
    } // End of if kind.
} // End of fn trigger_kind.

/// The VARIANT_BOOL `put_Enabled` takes for `state` (-1 enabled, 0 disabled).
fn variant_bool(state: TaskState) -> VARIANT_BOOL {
    match state {
        TaskState::Enabled => VARIANT_TRUE,
        TaskState::Disabled => VARIANT_FALSE,
    } // End of match state.
} // End of fn variant_bool.

/// The VARIANT_BOOL of `value` (-1 true, 0 false).
fn variant_flag(value: bool) -> VARIANT_BOOL {
    if value { VARIANT_TRUE } else { VARIANT_FALSE }
} // End of fn variant_flag.

/// The state a VARIANT_BOOL stands for (any non-zero value is true).
fn state_of(enabled: VARIANT_BOOL) -> TaskState {
    let is_enabled = enabled.0 != 0;

    if is_enabled {
        TaskState::Enabled
    } else {
        TaskState::Disabled
    } // End of if is_enabled.
} // End of fn state_of.

/// A VT_I4 VARIANT holding a collection index (no resources, nothing to clear).
fn index_variant(index: i32) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_I4,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { lVal: index },
            }),
        },
    }
} // End of fn index_variant.

/// A BSTR's exact UTF-16 units.
fn bstr_text(text: &BSTR) -> WideText {
    WideText::from_units(text.to_vec())
} // End of fn bstr_text.

/// An `OsStr`'s exact UTF-16 units.
fn os_units(text: &OsStr) -> Vec<u16> {
    text.encode_wide().collect()
} // End of fn os_units.

/// True for an HRESULT wrapping `ERROR_FILE_NOT_FOUND` or `ERROR_PATH_NOT_FOUND`.
fn is_not_found(error: &windows::core::Error) -> bool {
    let code: Option<u32> = win32_from_hresult(error.code().0);

    code.is_some_and(|found| NOT_FOUND_CODES.contains(&found))
} // End of fn is_not_found.

/// The error target of a task or folder path (display only).
fn task_target(path: &WideText) -> OsTarget {
    OsTarget::Task(path.to_string_lossy())
} // End of fn task_target.

/// Appends `path` unless the list already names it.
fn push_once(folders: &mut Vec<WideText>, path: WideText) {
    let is_listed = folders.contains(&path);

    if !is_listed {
        folders.push(path);
    } // End of if not listed.
} // End of fn push_once.

/// `Cancelled` when `cancel` is set.
fn check_cancel(cancel: &CancelToken) -> Result<(), OsError> {
    let is_cancelled = cancel.is_cancelled();

    if is_cancelled {
        Err(OsError::cancelled(OsOperation::ListTasks, OsTarget::System))
    } else {
        Ok(())
    } // End of if is_cancelled.
} // End of fn check_cancel.

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    } // End of fn units.

    #[test]
    fn task_paths_split_at_the_last_backslash() {
        let parts = split_task_path(&units(r"\CandorTest\sub\Task")).unwrap();

        assert_eq!(parts.folder, units(r"\CandorTest\sub"));
        assert_eq!(parts.name, units("Task"));
        assert_eq!(split_task_path(&units(r"\Task")), None);
        assert_eq!(split_task_path(&units(r"\CandorTest\")), None);
        assert_eq!(split_task_path(&units(r"CandorTest\Task")), None);

        let mut with_nul = units(r"\CandorTest\Ta");

        with_nul.push(0);
        assert_eq!(split_task_path(&with_nul), None);
    } // End of fn task_paths_split_at_the_last_backslash.

    #[test]
    fn own_folder_chain_stops_at_the_own_root() {
        let chain: Vec<Vec<u16>> = own_folder_chain(&units(r"\CandorTest\a\b"));

        assert_eq!(
            chain,
            vec![
                units(r"\CandorTest\a\b"),
                units(r"\CandorTest\a"),
                units(r"\CandorTest")
            ]
        );
        assert!(own_folder_chain(&units(r"\Microsoft\Windows")).is_empty());
        assert!(own_folder_chain(&units(r"\")).is_empty());
    } // End of fn own_folder_chain_stops_at_the_own_root.

    #[test]
    fn non_own_paths_are_refused_before_any_com_call() {
        let store = WindowsTaskStore::new();
        let path = TaskPath(WideText::from(r"\Microsoft\Windows\Defrag\ScheduledDefrag"));
        let spec = OwnTaskSpec {
            path: path.clone(),
            program: std::path::PathBuf::from(r"D:\x.exe"),
            arguments: WideText::from(""),
            schedule: None,
        };

        let register = store.register_own(&spec).unwrap_err();
        let delete = store.delete_own(&path).unwrap_err();
        let folder = store
            .own_folder_exists(&WideText::from(r"\Microsoft"))
            .unwrap_err();

        assert_eq!(register.kind(), OsErrorKind::Unsupported);
        assert_eq!(delete.kind(), OsErrorKind::Unsupported);
        assert_eq!(folder.kind(), OsErrorKind::Unsupported);
    } // End of fn non_own_paths_are_refused_before_any_com_call.

    #[test]
    fn the_own_root_folder_itself_is_not_a_task() {
        let store = WindowsTaskStore::new();
        let error = store
            .delete_own(&TaskPath(WideText::from(r"\CandorTest")))
            .unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::Unsupported);
    } // End of fn the_own_root_folder_itself_is_not_a_task.

    #[test]
    fn a_relative_program_is_refused() {
        let store = WindowsTaskStore::new();
        let spec = OwnTaskSpec {
            path: TaskPath(WideText::from(r"\CandorTest\Never")),
            program: std::path::PathBuf::from("relative.exe"),
            arguments: WideText::from(""),
            schedule: None,
        };

        assert_eq!(
            store.register_own(&spec).unwrap_err().kind(),
            OsErrorKind::InvalidData
        );
    } // End of fn a_relative_program_is_refused.

    #[test]
    fn variant_bools_map_both_ways() {
        assert_eq!(variant_bool(TaskState::Enabled).0, -1);
        assert_eq!(variant_bool(TaskState::Disabled).0, 0);
        assert_eq!(state_of(VARIANT_BOOL(-1)), TaskState::Enabled);
        assert_eq!(state_of(VARIANT_BOOL(1)), TaskState::Enabled);
        assert_eq!(state_of(VARIANT_BOOL(0)), TaskState::Disabled);
    } // End of fn variant_bools_map_both_ways.

    #[test]
    fn trigger_types_map_to_kinds() {
        assert_eq!(trigger_kind(TASK_TRIGGER_LOGON), TaskTriggerKind::Logon);
        assert_eq!(trigger_kind(TASK_TRIGGER_BOOT), TaskTriggerKind::Boot);
        assert_eq!(trigger_kind(TASK_TRIGGER_WEEKLY), TaskTriggerKind::Schedule);
        assert_eq!(trigger_kind(TASK_TRIGGER_IDLE), TaskTriggerKind::Idle);
        assert_eq!(
            trigger_kind(TASK_TRIGGER_SESSION_STATE_CHANGE),
            TaskTriggerKind::Event
        );
        assert_eq!(trigger_kind(TASK_TRIGGER_TYPE2(7)), TaskTriggerKind::Other);
    } // End of fn trigger_types_map_to_kinds.

    #[test]
    fn relative_folder_names_drop_the_leading_backslash() {
        assert_eq!(
            relative_to_root(&units(r"\CandorTest")),
            units("CandorTest").as_slice()
        );
        assert_eq!(relative_to_root(&units("x")), units("x").as_slice());
    } // End of fn relative_folder_names_drop_the_leading_backslash.

    /// 03:30 on Monday and Friday.
    fn monday_and_friday() -> TaskSchedule {
        TaskSchedule::Weekly {
            days: candor_os::WeekdaySet::from_bits(0b010_0010).unwrap(),
            at: TimeOfDay::new(3, 30).unwrap(),
        }
    } // End of fn monday_and_friday.

    /// The XML of an unregistered definition.
    fn definition_xml(definition: &ITaskDefinition) -> String {
        let mut text = BSTR::new();

        // SAFETY: `definition` is live; `text` is an empty (null) BSTR the call fills, so
        // nothing is overwritten or leaked, and `text` frees the result when dropped.
        unsafe { definition.XmlText(&raw mut text) }.unwrap();
        String::from_utf16_lossy(&text)
    } // End of fn definition_xml.

    #[test]
    fn principal_is_the_interactive_token_at_least_privilege_for_every_schedule() {
        let daily = TaskSchedule::Daily {
            at: TimeOfDay::new(0, 5).unwrap(),
        };

        for schedule in [None, Some(daily), Some(monday_and_friday())] {
            let values: OwnDefinition = own_definition(schedule);

            assert_eq!(values.logon_type, TASK_LOGON_INTERACTIVE_TOKEN);
            assert_eq!(values.run_level, TASK_RUNLEVEL_LUA);
            assert_eq!(
                values.settings,
                SettingsValues {
                    enabled: true,
                    hidden: false,
                    allow_demand_start: true,
                    start_when_available: false,
                    multiple_instances: TASK_INSTANCES_IGNORE_NEW,
                }
            );
        } // End of for schedule.
    } // End of fn principal_is_the_interactive_token_at_least_privilege_for_every_schedule.

    #[test]
    fn schedules_become_daily_and_weekly_trigger_values() {
        let daily = TaskSchedule::Daily {
            at: TimeOfDay::new(0, 5).unwrap(),
        };

        assert_eq!(own_definition(None).trigger, None);
        assert_eq!(
            own_definition(Some(daily)).trigger,
            Some(TriggerValues::Daily {
                start_boundary: "2025-01-01T00:05:00".to_owned()
            })
        );
        assert_eq!(
            own_definition(Some(monday_and_friday())).trigger,
            Some(TriggerValues::Weekly {
                start_boundary: "2025-01-01T03:30:00".to_owned(),
                days_of_week: 34
            })
        );
    } // End of fn schedules_become_daily_and_weekly_trigger_values.

    #[test]
    fn filled_definition_xml_has_the_trigger_principal_and_settings_without_registering() {
        // Connecting and filling a new definition changes nothing: no task is registered.
        let target = OsTarget::Task("unregistered definition".to_owned());
        let scheduler = Scheduler::connect(OsOperation::RegisterTask, &target).unwrap();
        let definition: ITaskDefinition = scheduler.new_definition().unwrap();
        let values: OwnDefinition = own_definition(Some(monday_and_friday()));

        describe_own_task(
            &definition,
            &values,
            &units(r"D:\CandorTestRoot\candor.exe"),
            &units("scan --report-only --profile daily"),
        )
        .unwrap();

        let xml: String = definition_xml(&definition);
        // SAFETY: `definition` is live; the call returns its principal.
        let principal: IPrincipal = unsafe { definition.Principal() }.unwrap();
        let mut logon_type = TASK_LOGON_TYPE::default();
        let mut run_level = TASK_RUNLEVEL_TYPE(-1);

        // SAFETY: `principal` is live and `logon_type` a valid out location for the call.
        unsafe { principal.LogonType(&raw mut logon_type) }.unwrap();
        // SAFETY: `principal` is live and `run_level` a valid out location for the call.
        unsafe { principal.RunLevel(&raw mut run_level) }.unwrap();

        // The definition XML leaves a default principal without a user out; its values are
        // read back through IPrincipal instead.
        assert_eq!(logon_type, TASK_LOGON_INTERACTIVE_TOKEN);
        assert_eq!(run_level, TASK_RUNLEVEL_LUA);

        for expected in [
            "<StartBoundary>2025-01-01T03:30:00</StartBoundary>",
            "<WeeksInterval>1</WeeksInterval>",
            "<Monday",
            "<Friday",
            "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
            "<ExecutionTimeLimit>PT72H</ExecutionTimeLimit>",
            "<StartWhenAvailable>false</StartWhenAvailable>",
            "<AllowStartOnDemand>true</AllowStartOnDemand>",
            "<Hidden>false</Hidden>",
            "<Author>Candor</Author>",
            "<Arguments>scan --report-only --profile daily</Arguments>",
        ] {
            assert!(xml.contains(expected), "{expected} missing from {xml}");
        } // End of for expected.

        for refused in [
            "<Sunday",
            "<Saturday",
            "<UserId>",
            "Password",
            "HighestAvailable",
        ] {
            assert!(!xml.contains(refused), "{refused} found in {xml}");
        } // End of for refused.
    } // End of fn filled_definition_xml_has_the_trigger_principal_and_settings_without_registering.

    #[test]
    fn daily_definition_xml_has_a_day_interval_of_one() {
        let target = OsTarget::Task("unregistered definition".to_owned());
        let scheduler = Scheduler::connect(OsOperation::RegisterTask, &target).unwrap();
        let definition: ITaskDefinition = scheduler.new_definition().unwrap();
        let daily = TaskSchedule::Daily {
            at: TimeOfDay::new(23, 59).unwrap(),
        };

        describe_own_task(
            &definition,
            &own_definition(Some(daily)),
            &units(r"D:\CandorTestRoot\candor.exe"),
            &units("x"),
        )
        .unwrap();

        let xml: String = definition_xml(&definition);

        assert!(xml.contains("<DaysInterval>1</DaysInterval>"), "{xml}");
        assert!(
            xml.contains("<StartBoundary>2025-01-01T23:59:00</StartBoundary>"),
            "{xml}"
        );
        assert!(!xml.contains("<ScheduleByWeek>"), "{xml}");
    } // End of fn daily_definition_xml_has_a_day_interval_of_one.
} // End of mod tests.
