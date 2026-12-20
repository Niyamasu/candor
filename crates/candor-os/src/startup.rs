//! OS-neutral traits and types for startup and background load (PLAN.md part D).
//!
//! - [`StartupStore`]: Run and RunOnce keys, Startup folders, their `StartupApproved` values,
//!   browser profile files (read-only) and boot-time events (admin only).
//! - [`ServiceStore`]: services and their start type; changing a start type needs admin.
//! - [`TaskStore`]: scheduled tasks, their enabled state, and Candor's own tasks.
//! - [`SignatureVerifier`]: the publisher of an executable, with revocation never checked
//!   (no network, spec rule 9).
//!
//! Raw OS bytes stay raw here (`StartupApproved` values, `.lnk` files, browser JSON); the pure
//! parsers in `candor-fs-parsers` decode them inside `candor-core`. Contract for every
//! implementation: reads change nothing; the only writes are [`StartupStore::write_approved`]
//! (current-user scope only), [`ServiceStore::set_start_config`] (inside the elevated helper),
//! [`TaskStore::set_state`] and Candor's own tasks; nothing is ever deleted except a task in an
//! own folder ([`OWN_TASK_FOLDERS`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::OsError;
use crate::storage::FileTime;
use crate::wide_text::WideText;

/// The largest `.lnk` file read from a Startup folder.
pub const MAX_SHORTCUT_BYTES: usize = 1024 * 1024;

/// The largest browser profile file read (`Preferences`, `Secure Preferences`,
/// `extensions.json`).
pub const MAX_BROWSER_FILE_BYTES: usize = 16 * 1024 * 1024;

/// The most boot events one call returns.
pub const MAX_BOOT_EVENTS: usize = 512;

/// The task folders Candor may create tasks in and delete tasks from.
pub const OWN_TASK_FOLDERS: [&str; 2] = [r"\Candor\", r"\CandorTest\"];

/// Whose startup entry this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartupScope {
    /// The current user (HKCU, the user's Startup folder).
    User,
    /// Every user (HKLM, the all-users Startup folder).
    Machine,
} // End of enum StartupScope.

/// Which registry view a key was read through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryView {
    /// The native (64-bit) view.
    Native,
    /// The 32-bit view (`WOW6432Node`).
    Wow6432,
} // End of enum RegistryView.

/// Where a startup entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum StartupSource {
    /// A `...\CurrentVersion\Run` value.
    Run {
        /// HKCU or HKLM.
        scope: StartupScope,
        /// The registry view.
        view: RegistryView,
    },
    /// A `...\CurrentVersion\RunOnce` value (no approval value; reported only).
    RunOnce {
        /// HKCU or HKLM.
        scope: StartupScope,
        /// The registry view.
        view: RegistryView,
    },
    /// A file in a Startup folder.
    StartupFolder {
        /// The user's or the all-users folder.
        scope: StartupScope,
    },
} // End of enum StartupSource.

/// The `Explorer\StartupApproved` subkey holding an entry's approval value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovedKind {
    /// `StartupApproved\Run` (native Run values).
    Run,
    /// `StartupApproved\Run32` (`WOW6432Node` Run values).
    Run32,
    /// `StartupApproved\StartupFolder`.
    StartupFolder,
} // End of enum ApprovedKind.

/// The exact location of one `StartupApproved` value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ApprovedSlot {
    /// HKCU or HKLM (Candor writes only [`StartupScope::User`]).
    pub scope: StartupScope,
    /// The subkey.
    pub kind: ApprovedKind,
    /// The value name (the Run value name or the Startup-folder file name).
    pub value_name: WideText,
} // End of struct ApprovedSlot.

/// One startup entry as the OS holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    /// Where it comes from.
    pub source: StartupSource,
    /// The Run value name or the Startup-folder file name.
    pub name: WideText,
    /// The Run value data, unexpanded, exactly as stored (Run and RunOnce only).
    pub command: Option<WideText>,
    /// The Startup-folder file (Startup folders only).
    pub file_path: Option<PathBuf>,
    /// The `.lnk` bytes for a Startup-folder shortcut, at most [`MAX_SHORTCUT_BYTES`].
    pub shortcut: Option<Vec<u8>>,
    /// Where its approval value lives; `None` for RunOnce.
    pub approved_slot: Option<ApprovedSlot>,
    /// The approval value's raw bytes; `None` when the value is absent.
    pub approved: Option<Vec<u8>>,
} // End of struct StartupEntry.

/// A startup source that could not be read.
#[derive(Debug)]
pub struct StartupSourceIssue {
    /// The source.
    pub source: StartupSource,
    /// Why it could not be read.
    pub error: OsError,
} // End of struct StartupSourceIssue.

/// Every readable startup entry, with the sources that failed.
#[derive(Debug, Default)]
pub struct StartupListing {
    /// The entries.
    pub entries: Vec<StartupEntry>,
    /// The sources that failed; the listing is incomplete when this is not empty.
    pub issues: Vec<StartupSourceIssue>,
} // End of struct StartupListing.

/// A browser whose profile files Candor reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Browser {
    /// Google Chrome.
    Chrome,
    /// Microsoft Edge.
    Edge,
    /// Mozilla Firefox.
    Firefox,
} // End of enum Browser.

/// Which profile file was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserFileKind {
    /// Chromium `Preferences`.
    Preferences,
    /// Chromium `Secure Preferences`.
    SecurePreferences,
    /// Firefox `extensions.json`.
    FirefoxExtensions,
} // End of enum BrowserFileKind.

/// One browser profile file's bytes (read-only; Candor never writes these files).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfileFile {
    /// The browser.
    pub browser: Browser,
    /// The profile folder.
    pub profile_dir: PathBuf,
    /// The file.
    pub kind: BrowserFileKind,
    /// Its content, at most [`MAX_BROWSER_FILE_BYTES`].
    pub bytes: Vec<u8>,
} // End of struct BrowserProfileFile.

/// One `Microsoft-Windows-Diagnostics-Performance/Operational` event (100 to 110).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootEvent {
    /// The event id: 100 boot, 101 app, 102 driver, 103 service, 109 device.
    pub event_id: u32,
    /// When it was logged.
    pub time: FileTime,
    /// `BootTime` in ms (event 100).
    pub boot_time_ms: Option<u64>,
    /// `MainPathBootTime` in ms (event 100).
    pub main_path_ms: Option<u64>,
    /// `BootPostBootTime` in ms (event 100).
    pub post_boot_ms: Option<u64>,
    /// The item that slowed startup (events 101 to 109).
    pub item_name: Option<String>,
    /// The item's friendly name.
    pub item_friendly_name: Option<String>,
    /// `TotalTime` or `DegradationTime` in ms for the item.
    pub degradation_ms: Option<u64>,
} // End of struct BootEvent.

/// Startup entries, their approval values, browser files and boot events.
pub trait StartupStore: Send + Sync {
    /// Lists every Run, RunOnce and Startup-folder entry with its approval value.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListStartupEntries` when nothing could be read; a single
    /// failed source goes into [`StartupListing::issues`].
    fn entries(&self, cancel: &CancelToken) -> Result<StartupListing, OsError>;

    /// Reads one approval value now (`None` when absent), for the drift check before a write.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadStartupApproved`.
    fn read_approved(&self, slot: &ApprovedSlot) -> Result<Option<Vec<u8>>, OsError>;

    /// Writes one approval value, or deletes it when `value` is `None` (undo of a value that
    /// was absent). Implementations refuse [`StartupScope::Machine`] with kind `Unsupported`
    /// without touching the registry (PLAN.md D.4).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `WriteStartupApproved`.
    fn write_approved(&self, slot: &ApprovedSlot, value: Option<&[u8]>) -> Result<(), OsError>;

    /// Reads every Chrome, Edge and Firefox profile file that lists extensions (read-only).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadBrowserProfile` when the profile roots cannot be listed;
    /// a missing browser is an empty result, not an error.
    fn browser_files(&self, cancel: &CancelToken) -> Result<Vec<BrowserProfileFile>, OsError>;

    /// Reads up to `max_events` (capped at [`MAX_BOOT_EVENTS`]) boot events, newest first.
    /// A standard user is refused by Windows; the elevated helper calls this.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadBootEvents` (kind `NeedsElevation` when access is
    /// denied).
    fn boot_events(
        &self,
        max_events: usize,
        cancel: &CancelToken,
    ) -> Result<Vec<BootEvent>, OsError>;
} // End of trait StartupStore.

/// A service start type (`SERVICE_*_START`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceStartType {
    /// 0, drivers only.
    Boot,
    /// 1, drivers only.
    System,
    /// 2, automatic.
    Auto,
    /// 3, manual (on demand).
    Demand,
    /// 4, disabled.
    Disabled,
} // End of enum ServiceStartType.

impl ServiceStartType {
    /// The raw `dwStartType` value.
    #[must_use]
    pub fn raw(self) -> u32 {
        match self {
            Self::Boot => 0,
            Self::System => 1,
            Self::Auto => 2,
            Self::Demand => 3,
            Self::Disabled => 4,
        } // End of match self.
    } // End of fn raw.

    /// The start type for a raw value, `None` for any other number.
    #[must_use]
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Boot),
            1 => Some(Self::System),
            2 => Some(Self::Auto),
            3 => Some(Self::Demand),
            4 => Some(Self::Disabled),
            _ => None,
        } // End of match raw.
    } // End of fn from_raw.
} // End of impl ServiceStartType.

/// A service's start configuration: the start type and the delayed-start flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServiceStartConfig {
    /// The start type.
    pub start_type: ServiceStartType,
    /// `SERVICE_DELAYED_AUTO_START_INFO.fDelayedAutostart` (meaningful for `Auto` only).
    pub delayed_auto_start: bool,
} // End of struct ServiceStartConfig.

/// Whether a service runs now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceRunState {
    /// Stopped.
    Stopped,
    /// Running.
    Running,
    /// Starting, stopping, paused or pending.
    Other,
} // End of enum ServiceRunState.

/// One Win32 service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntry {
    /// The service (key) name.
    pub name: WideText,
    /// The display name.
    pub display_name: WideText,
    /// `lpBinaryPathName`, exactly as configured.
    pub binary_path: Option<WideText>,
    /// The start configuration.
    pub start: ServiceStartConfig,
    /// The current state.
    pub state: ServiceRunState,
} // End of struct ServiceEntry.

/// The service list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServiceListing {
    /// The services whose configuration was readable.
    pub services: Vec<ServiceEntry>,
    /// Services listed whose configuration could not be read.
    pub config_unreadable: Vec<WideText>,
    /// Always true on Windows: the SCM silently omits services that refuse
    /// `SERVICE_QUERY_STATUS`, so Candor says "list may be incomplete".
    pub possibly_incomplete: bool,
} // End of struct ServiceListing.

/// Services and their start configuration.
pub trait ServiceStore: Send + Sync {
    /// Lists the Win32 services with their start configuration.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListServices`.
    fn services(&self, cancel: &CancelToken) -> Result<ServiceListing, OsError>;

    /// Reads one service's start configuration now (drift check).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadServiceConfig`.
    fn start_config(&self, name: &WideText) -> Result<ServiceStartConfig, OsError>;

    /// Changes one service's start configuration (`ChangeServiceConfig` and
    /// `ChangeServiceConfig2`). Needs admin; called inside the elevated helper only.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ChangeServiceConfig` (kind `NeedsElevation` for a
    /// standard user).
    fn set_start_config(&self, name: &WideText, config: ServiceStartConfig) -> Result<(), OsError>;
} // End of trait ServiceStore.

/// A scheduled task's full path, such as `\Microsoft\Windows\Defrag\ScheduledDefrag`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaskPath(pub WideText);

impl TaskPath {
    /// True when the task sits directly or deeper in one of [`OWN_TASK_FOLDERS`]
    /// (case-insensitive), so Candor may create or delete it. A path with a `/`, an empty,
    /// `.` or `..` component is never own: whether Task Scheduler normalizes such a path is
    /// (unverified), so `\CandorTest\..\Microsoft\X` cannot reach another folder.
    #[must_use]
    pub fn is_own(&self) -> bool {
        let Some(text) = self.0.to_string_exact() else {
            return false;
        }; // End of let-else text.
        let lower: String = text.to_lowercase();
        let is_plain = is_plain_task_path(&lower);

        is_plain
            && OWN_TASK_FOLDERS
                .iter()
                .any(|folder| is_under_folder(&lower, folder))
    } // End of fn is_own.

    /// True when the task is under `\Microsoft\` (Advanced risk, PLAN.md D.4).
    #[must_use]
    pub fn is_microsoft(&self) -> bool {
        let lower: String = self.0.to_string_lossy().to_lowercase();

        lower.starts_with(r"\microsoft\")
    } // End of fn is_microsoft.
} // End of impl TaskPath.

/// True when `path` starts with `\`, holds no `/` and every component after the first `\` is
/// a real name (not empty, `.` or `..`).
fn is_plain_task_path(path: &str) -> bool {
    let has_slash = path.contains('/');
    let rest: Option<&str> = path.strip_prefix('\\');
    let has_bad_component = rest.is_none_or(|names| names.split('\\').any(is_bad_component));

    !has_slash && !has_bad_component
} // End of fn is_plain_task_path.

/// True for an empty, `.` or `..` path component.
fn is_bad_component(name: &str) -> bool {
    matches!(name, "" | "." | "..")
} // End of fn is_bad_component.

/// True when `lower_path` is strictly inside `folder` (compared in lowercase) and names a
/// task, not the folder itself.
fn is_under_folder(lower_path: &str, folder: &str) -> bool {
    let lower_folder: String = folder.to_lowercase();
    let is_longer = lower_path.len() > lower_folder.len();

    is_longer && lower_path.starts_with(&lower_folder)
} // End of fn is_under_folder.

/// Whether a task is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskState {
    /// `IRegisteredTask::Enabled` is true.
    Enabled,
    /// `IRegisteredTask::Enabled` is false.
    Disabled,
} // End of enum TaskState.

/// One exec action of a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAction {
    /// `IExecAction::Path`.
    pub program: WideText,
    /// `IExecAction::Arguments`.
    pub arguments: Option<WideText>,
} // End of struct TaskAction.

/// A task trigger's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskTriggerKind {
    /// At logon.
    Logon,
    /// At boot.
    Boot,
    /// On a time or calendar schedule.
    Schedule,
    /// When idle.
    Idle,
    /// On an event or a session change.
    Event,
    /// Anything else.
    Other,
} // End of enum TaskTriggerKind.

/// One scheduled task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskInfo {
    /// The task path.
    pub path: TaskPath,
    /// Enabled or disabled.
    pub state: TaskState,
    /// `ITaskSettings::Hidden`.
    pub hidden: bool,
    /// `IRegistrationInfo::Author`.
    pub author: Option<WideText>,
    /// The exec actions (other action kinds are not listed).
    pub actions: Vec<TaskAction>,
    /// The trigger kinds.
    pub triggers: Vec<TaskTriggerKind>,
} // End of struct ScheduledTaskInfo.

/// The task list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TaskListing {
    /// The readable tasks.
    pub tasks: Vec<ScheduledTaskInfo>,
    /// Folders that could not be listed (the list is incomplete when not empty).
    pub unreadable_folders: Vec<WideText>,
} // End of struct TaskListing.

/// A local time of day for a schedule trigger (hour 0-23, minute 0-59).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "(u8, u8)", into = "(u8, u8)")]
pub struct TimeOfDay {
    hour: u8,
    minute: u8,
} // End of struct TimeOfDay.

impl TimeOfDay {
    /// The time `hour:minute`, or `None` when either part is out of range.
    #[must_use]
    pub fn new(hour: u8, minute: u8) -> Option<Self> {
        let is_valid = hour < 24 && minute < 60;

        is_valid.then_some(Self { hour, minute })
    } // End of fn new.

    /// The hour (0-23).
    #[must_use]
    pub fn hour(self) -> u8 {
        self.hour
    } // End of fn hour.

    /// The minute (0-59).
    #[must_use]
    pub fn minute(self) -> u8 {
        self.minute
    } // End of fn minute.
} // End of impl TimeOfDay.

impl TryFrom<(u8, u8)> for TimeOfDay {
    type Error = String;

    fn try_from(value: (u8, u8)) -> Result<Self, Self::Error> {
        let (hour, minute) = value;

        Self::new(hour, minute).ok_or_else(|| format!("time {hour}:{minute} is out of range"))
    } // End of fn try_from.
} // End of impl TryFrom<(u8, u8)> for TimeOfDay.

impl From<TimeOfDay> for (u8, u8) {
    fn from(value: TimeOfDay) -> Self {
        (value.hour, value.minute)
    } // End of fn from.
} // End of impl From<TimeOfDay> for (u8, u8).

/// A non-empty set of weekdays, as Task Scheduler's `DaysOfWeek` bits (Sunday = 1, Monday = 2,
/// ... Saturday = 64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct WeekdaySet(u8);

impl WeekdaySet {
    /// The set from its bits, or `None` when it is empty or has a bit above Saturday.
    #[must_use]
    pub fn from_bits(bits: u8) -> Option<Self> {
        let is_valid = bits != 0 && bits < 0x80;

        is_valid.then_some(Self(bits))
    } // End of fn from_bits.

    /// The `DaysOfWeek` bits.
    #[must_use]
    pub fn bits(self) -> u8 {
        self.0
    } // End of fn bits.
} // End of impl WeekdaySet.

impl TryFrom<u8> for WeekdaySet {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_bits(value).ok_or_else(|| format!("weekday bits {value:#x} are not valid"))
    } // End of fn try_from.
} // End of impl TryFrom<u8> for WeekdaySet.

impl From<WeekdaySet> for u8 {
    fn from(value: WeekdaySet) -> Self {
        value.0
    } // End of fn from.
} // End of impl From<WeekdaySet> for u8.

/// When one of Candor's own tasks runs (a time trigger; runs only while the user is signed
/// in, because the task uses the interactive token and stores no password).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TaskSchedule {
    /// Every day at a local time (`IDailyTrigger`, interval 1).
    Daily {
        /// The local start time.
        at: TimeOfDay,
    },
    /// On the given weekdays at a local time (`IWeeklyTrigger`, every week).
    Weekly {
        /// The weekdays.
        days: WeekdaySet,
        /// The local start time.
        at: TimeOfDay,
    },
} // End of enum TaskSchedule.

/// A task Candor registers in one of its own folders (runs as the current user, interactive
/// token, least privilege; started on demand, or by `schedule` when set).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnTaskSpec {
    /// The task path; must satisfy [`TaskPath::is_own`].
    pub path: TaskPath,
    /// The program's absolute path.
    pub program: PathBuf,
    /// The argument string, passed verbatim.
    pub arguments: WideText,
    /// The time trigger, or `None` for a task started only on demand.
    pub schedule: Option<TaskSchedule>,
} // End of struct OwnTaskSpec.

/// Scheduled tasks (Task Scheduler 2.0).
pub trait TaskStore: Send + Sync {
    /// Lists the tasks of every readable folder.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListTasks` when the root folder cannot be read.
    fn tasks(&self, cancel: &CancelToken) -> Result<TaskListing, OsError>;

    /// Reads one task's state now (drift check).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListTasks` (kind `NotFound` for a missing task).
    fn state(&self, path: &TaskPath) -> Result<TaskState, OsError>;

    /// Enables or disables one task (`IRegisteredTask::put_Enabled`).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ChangeTask` (kind `AccessDenied` for a system task as a
    /// standard user).
    fn set_state(&self, path: &TaskPath, state: TaskState) -> Result<(), OsError>;

    /// Registers a task in an own folder, replacing a task of the same path.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RegisterTask`; kind `Unsupported` when the path is not own.
    fn register_own(&self, spec: &OwnTaskSpec) -> Result<(), OsError>;

    /// Deletes a task in an own folder.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RegisterTask`; kind `Unsupported` when the path is not own.
    fn delete_own(&self, path: &TaskPath) -> Result<(), OsError>;
} // End of trait TaskStore.

/// The outcome of a signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum SignatureStatus {
    /// Signed, and the chain is trusted (revocation not checked).
    Trusted,
    /// Signed, but WinVerifyTrust refused it (the HRESULT says why).
    Untrusted {
        /// The WinVerifyTrust result.
        code: i32,
    },
    /// No signature (embedded or catalog).
    Unsigned,
} // End of enum SignatureStatus.

/// Whether revocation was checked; always not, so no network call is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevocationCheck {
    /// Revocation was not checked (`WTD_REVOKE_NONE`, cache-only retrieval).
    NotChecked,
} // End of enum RevocationCheck.

/// A file's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// Trusted, untrusted or unsigned.
    pub status: SignatureStatus,
    /// The signer's simple display name, when signed.
    pub signer: Option<String>,
    /// True when the signature came from a catalog, not the file.
    pub catalog_signed: bool,
    /// Always [`RevocationCheck::NotChecked`].
    pub revocation: RevocationCheck,
} // End of struct SignatureInfo.

/// Verifies Authenticode signatures without network access.
pub trait SignatureVerifier: Send + Sync {
    /// Checks the signature of `file` (embedded first, then catalogs).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `VerifySignature` when the file cannot be opened.
    fn verify(&self, file: &Path, cancel: &CancelToken) -> Result<SignatureInfo, OsError>;
} // End of trait SignatureVerifier.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_type_round_trips_and_rejects_unknown() {
        let all: [ServiceStartType; 5] = [
            ServiceStartType::Boot,
            ServiceStartType::System,
            ServiceStartType::Auto,
            ServiceStartType::Demand,
            ServiceStartType::Disabled,
        ];

        for start_type in all {
            assert_eq!(
                ServiceStartType::from_raw(start_type.raw()),
                Some(start_type)
            );
        } // End of for start_type.

        assert_eq!(ServiceStartType::from_raw(5), None);
    } // End of fn start_type_round_trips_and_rejects_unknown.

    #[test]
    fn own_task_paths_are_inside_own_folders_only() {
        let own = TaskPath(WideText::from(r"\CandorTest\toggle"));
        let own_upper = TaskPath(WideText::from(r"\CANDOR\scan"));
        let folder_itself = TaskPath(WideText::from(r"\Candor\"));
        let foreign = TaskPath(WideText::from(r"\Microsoft\Windows\Defrag\ScheduledDefrag"));
        let lookalike = TaskPath(WideText::from(r"\CandorX\task"));

        assert!(own.is_own());
        assert!(own_upper.is_own());
        assert!(!folder_itself.is_own());
        assert!(!foreign.is_own());
        assert!(!lookalike.is_own());
        assert!(foreign.is_microsoft());
    } // End of fn own_task_paths_are_inside_own_folders_only.

    #[test]
    fn own_task_paths_with_dot_parts_or_slashes_are_refused() {
        let refused = [
            r"\CandorTest\..\Microsoft\Windows\Defrag\ScheduledDefrag",
            r"\Candor\.\task",
            r"\Candor\\task",
            r"\Candor\sub/../task",
            r"\CandorTest\task\..",
            r"Candor\task",
        ];

        for text in refused {
            let path = TaskPath(WideText::from(text));

            assert!(!path.is_own(), "{text}");
        } // End of for text.

        assert!(TaskPath(WideText::from(r"\CandorTest\sub\task.v2")).is_own());
    } // End of fn own_task_paths_with_dot_parts_or_slashes_are_refused.
} // End of mod tests.
