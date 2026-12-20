//! In-memory fakes of the part D traits: [`FakeStartupStore`], [`FakeServiceStore`],
//! [`FakeTaskStore`] and [`FakeSignatureVerifier`].
//!
//! Each holds its state behind a mutex, applies writes to that state (so a read after a write
//! sees it) and records every write, so tests assert exactly what would have changed. Nothing
//! touches the real registry, SCM, Task Scheduler or files.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{
    ApprovedSlot, BootEvent, BrowserProfileFile, CancelToken, OsError, OsErrorKind, OsOperation,
    OsTarget, OwnTaskSpec, RevocationCheck, ScheduledTaskInfo, ServiceEntry, ServiceListing,
    ServiceStartConfig, ServiceStartType, ServiceStore, SignatureInfo, SignatureStatus,
    SignatureVerifier, StartupEntry, StartupListing, StartupScope, StartupSource,
    StartupSourceIssue, StartupStore, TaskListing, TaskPath, TaskState, TaskStore, WideText,
};

/// Locks `mutex`, keeping the data after a panic in another test thread.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
} // End of fn lock.

/// An error on the whole system.
fn system_error(operation: OsOperation, kind: OsErrorKind) -> OsError {
    OsError::new(operation, OsTarget::System, kind)
} // End of fn system_error.

/// The registry display text of a slot, for error targets.
fn slot_target(slot: &ApprovedSlot) -> OsTarget {
    let text: String = format!("{:?}\\{:?}\\{}", slot.scope, slot.kind, slot.value_name);

    OsTarget::Registry(text)
} // End of fn slot_target.

/// The state of [`FakeStartupStore`].
#[derive(Debug, Default)]
struct StartupState {
    entries: Vec<StartupEntry>,
    approved: BTreeMap<ApprovedSlot, Vec<u8>>,
    browser_files: Vec<BrowserProfileFile>,
    boot_events: Option<Vec<BootEvent>>,
    refused_slots: BTreeSet<ApprovedSlot>,
    writes: Vec<(ApprovedSlot, Option<Vec<u8>>)>,
    source_issues: Vec<(StartupSource, OsErrorKind)>,
} // End of struct StartupState.

/// A scripted [`StartupStore`].
#[derive(Debug, Default)]
pub struct FakeStartupStore {
    state: Mutex<StartupState>,
} // End of struct FakeStartupStore.

impl FakeStartupStore {
    /// An empty store; boot events are refused with `NeedsElevation` until scripted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds an entry; its `approved` bytes (if any) become the slot's current value.
    #[must_use]
    pub fn with_entry(self, entry: StartupEntry) -> Self {
        {
            let mut state = lock(&self.state);
            let slot_and_value: Option<(ApprovedSlot, Vec<u8>)> =
                entry.approved_slot.clone().zip(entry.approved.clone());

            if let Some((slot, value)) = slot_and_value {
                state.approved.insert(slot, value);
            } // End of if let slot_and_value.

            state.entries.push(entry);
        }
        self
    } // End of fn with_entry.

    /// Adds a browser profile file.
    #[must_use]
    pub fn with_browser_file(self, file: BrowserProfileFile) -> Self {
        lock(&self.state).browser_files.push(file);
        self
    } // End of fn with_browser_file.

    /// Makes boot events readable (as inside the elevated helper).
    #[must_use]
    pub fn with_boot_events(self, events: Vec<BootEvent>) -> Self {
        lock(&self.state).boot_events = Some(events);
        self
    } // End of fn with_boot_events.

    /// Reports `source` as unreadable with `kind` in every listing (a partial listing).
    #[must_use]
    pub fn with_source_issue(self, source: StartupSource, kind: OsErrorKind) -> Self {
        lock(&self.state).source_issues.push((source, kind));
        self
    } // End of fn with_source_issue.

    /// Makes writes to `slot` fail with access denied.
    #[must_use]
    pub fn refusing_writes_to(self, slot: ApprovedSlot) -> Self {
        lock(&self.state).refused_slots.insert(slot);
        self
    } // End of fn refusing_writes_to.

    /// Changes a value behind Candor's back (simulates drift); `None` deletes it.
    pub fn set_externally(&self, slot: &ApprovedSlot, value: Option<Vec<u8>>) {
        let mut state = lock(&self.state);

        match value {
            Some(bytes) => {
                state.approved.insert(slot.clone(), bytes);
            }
            None => {
                state.approved.remove(slot);
            }
        } // End of match value.
    } // End of fn set_externally.

    /// The current value of `slot`.
    #[must_use]
    pub fn current(&self, slot: &ApprovedSlot) -> Option<Vec<u8>> {
        lock(&self.state).approved.get(slot).cloned()
    } // End of fn current.

    /// Every write Candor made, in order.
    #[must_use]
    pub fn writes(&self) -> Vec<(ApprovedSlot, Option<Vec<u8>>)> {
        lock(&self.state).writes.clone()
    } // End of fn writes.
} // End of impl FakeStartupStore.

impl StartupStore for FakeStartupStore {
    fn entries(&self, _cancel: &CancelToken) -> Result<StartupListing, OsError> {
        let state = lock(&self.state);
        let entries: Vec<StartupEntry> = state
            .entries
            .iter()
            .map(|entry| with_current_value(entry, &state.approved))
            .collect();
        let issues: Vec<StartupSourceIssue> = state
            .source_issues
            .iter()
            .map(|(source, kind)| StartupSourceIssue {
                source: *source,
                error: system_error(OsOperation::ListStartupEntries, *kind),
            })
            .collect();

        Ok(StartupListing { entries, issues })
    } // End of fn entries.

    fn read_approved(&self, slot: &ApprovedSlot) -> Result<Option<Vec<u8>>, OsError> {
        Ok(self.current(slot))
    } // End of fn read_approved.

    fn write_approved(&self, slot: &ApprovedSlot, value: Option<&[u8]>) -> Result<(), OsError> {
        let mut state = lock(&self.state);
        let is_machine = slot.scope == StartupScope::Machine;
        let is_refused = state.refused_slots.contains(slot);

        if is_machine {
            return Err(OsError::new(
                OsOperation::WriteStartupApproved,
                slot_target(slot),
                OsErrorKind::Unsupported,
            ));
        } // End of if is_machine.

        if is_refused {
            return Err(OsError::new(
                OsOperation::WriteStartupApproved,
                slot_target(slot),
                OsErrorKind::AccessDenied,
            ));
        } // End of if is_refused.

        let owned: Option<Vec<u8>> = value.map(<[u8]>::to_vec);

        match &owned {
            Some(bytes) => {
                state.approved.insert(slot.clone(), bytes.clone());
            }
            None => {
                state.approved.remove(slot);
            }
        } // End of match owned.

        state.writes.push((slot.clone(), owned));
        Ok(())
    } // End of fn write_approved.

    fn browser_files(&self, _cancel: &CancelToken) -> Result<Vec<BrowserProfileFile>, OsError> {
        Ok(lock(&self.state).browser_files.clone())
    } // End of fn browser_files.

    fn boot_events(
        &self,
        max_events: usize,
        _cancel: &CancelToken,
    ) -> Result<Vec<BootEvent>, OsError> {
        let state = lock(&self.state);
        let Some(events) = state.boot_events.as_ref() else {
            return Err(system_error(
                OsOperation::ReadBootEvents,
                OsErrorKind::NeedsElevation,
            ));
        }; // End of let-else events.
        let limit: usize = max_events.min(candor_os::startup::MAX_BOOT_EVENTS);

        Ok(events.iter().take(limit).cloned().collect())
    } // End of fn boot_events.
} // End of impl StartupStore for FakeStartupStore.

/// `entry` with its approval value replaced by the store's current value.
fn with_current_value(
    entry: &StartupEntry,
    approved: &BTreeMap<ApprovedSlot, Vec<u8>>,
) -> StartupEntry {
    let mut copy: StartupEntry = entry.clone();

    copy.approved = entry
        .approved_slot
        .as_ref()
        .and_then(|slot| approved.get(slot).cloned());
    copy
} // End of fn with_current_value.

/// The state of [`FakeServiceStore`].
#[derive(Debug, Default)]
struct ServiceState {
    services: Vec<ServiceEntry>,
    is_admin: bool,
    changes: Vec<(WideText, ServiceStartConfig)>,
} // End of struct ServiceState.

/// A scripted [`ServiceStore`]; changes need [`FakeServiceStore::as_admin`], as on Windows.
#[derive(Debug, Default)]
pub struct FakeServiceStore {
    state: Mutex<ServiceState>,
} // End of struct FakeServiceStore.

impl FakeServiceStore {
    /// An empty store running as a standard user.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds a service.
    #[must_use]
    pub fn with_service(self, service: ServiceEntry) -> Self {
        lock(&self.state).services.push(service);
        self
    } // End of fn with_service.

    /// Runs as an administrator (inside the elevated helper).
    #[must_use]
    pub fn as_admin(self) -> Self {
        lock(&self.state).is_admin = true;
        self
    } // End of fn as_admin.

    /// Changes a service's start configuration behind Candor's back (simulates drift); not
    /// recorded in [`FakeServiceStore::changes`].
    pub fn set_externally(&self, name: &WideText, config: ServiceStartConfig) {
        let mut state = lock(&self.state);
        let found: Option<&mut ServiceEntry> = state
            .services
            .iter_mut()
            .find(|service| service.name.eq_ignore_case(name));

        if let Some(service) = found {
            service.start = config;
        } // End of if let service.
    } // End of fn set_externally.

    /// Every start-configuration change, in order.
    #[must_use]
    pub fn changes(&self) -> Vec<(WideText, ServiceStartConfig)> {
        lock(&self.state).changes.clone()
    } // End of fn changes.
} // End of impl FakeServiceStore.

/// True for the driver-only start types (Boot and System).
fn is_driver_start(start_type: ServiceStartType) -> bool {
    matches!(
        start_type,
        ServiceStartType::Boot | ServiceStartType::System
    )
} // End of fn is_driver_start.

/// The error for an unknown service.
fn unknown_service(operation: OsOperation, name: &WideText) -> OsError {
    OsError::new(
        operation,
        OsTarget::Service(name.to_string_lossy()),
        OsErrorKind::NotFound,
    )
} // End of fn unknown_service.

impl ServiceStore for FakeServiceStore {
    fn services(&self, _cancel: &CancelToken) -> Result<ServiceListing, OsError> {
        let services: Vec<ServiceEntry> = lock(&self.state).services.clone();

        Ok(ServiceListing {
            services,
            config_unreadable: Vec::new(),
            possibly_incomplete: true,
        })
    } // End of fn services.

    fn start_config(&self, name: &WideText) -> Result<ServiceStartConfig, OsError> {
        let state = lock(&self.state);

        state
            .services
            .iter()
            .find(|service| service.name.eq_ignore_case(name))
            .map(|service| service.start)
            .ok_or_else(|| unknown_service(OsOperation::ReadServiceConfig, name))
    } // End of fn start_config.

    fn set_start_config(&self, name: &WideText, config: ServiceStartConfig) -> Result<(), OsError> {
        let mut state = lock(&self.state);
        let is_standard_user = !state.is_admin;

        if is_standard_user {
            return Err(OsError::new(
                OsOperation::ChangeServiceConfig,
                OsTarget::Service(name.to_string_lossy()),
                OsErrorKind::NeedsElevation,
            ));
        } // End of if is_standard_user.

        let Some(service) = state
            .services
            .iter_mut()
            .find(|service| service.name.eq_ignore_case(name))
        else {
            return Err(unknown_service(OsOperation::ChangeServiceConfig, name));
        }; // End of let-else service.

        let touches_a_driver: bool =
            is_driver_start(service.start.start_type) || is_driver_start(config.start_type);

        if touches_a_driver {
            // As on Windows: a service now on Boot or System start, or a request naming
            // either, is refused before any change.
            return Err(OsError::new(
                OsOperation::ChangeServiceConfig,
                OsTarget::Service(name.to_string_lossy()),
                OsErrorKind::Unsupported,
            ));
        } // End of if touches_a_driver.

        service.start = config;
        state.changes.push((name.clone(), config));
        Ok(())
    } // End of fn set_start_config.
} // End of impl ServiceStore for FakeServiceStore.

/// The state of [`FakeTaskStore`].
#[derive(Debug, Default)]
struct TaskStoreState {
    tasks: BTreeMap<TaskPath, ScheduledTaskInfo>,
    denied: BTreeSet<TaskPath>,
    unreadable_folders: Vec<WideText>,
    changes: Vec<(TaskPath, TaskState)>,
    own: BTreeMap<TaskPath, OwnTaskSpec>,
} // End of struct TaskStoreState.

/// A scripted [`TaskStore`].
#[derive(Debug, Default)]
pub struct FakeTaskStore {
    state: Mutex<TaskStoreState>,
} // End of struct FakeTaskStore.

impl FakeTaskStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds a task.
    #[must_use]
    pub fn with_task(self, task: ScheduledTaskInfo) -> Self {
        lock(&self.state).tasks.insert(task.path.clone(), task);
        self
    } // End of fn with_task.

    /// Makes changes to `path` fail with access denied (a system task as a standard user).
    #[must_use]
    pub fn denying_changes_to(self, path: TaskPath) -> Self {
        lock(&self.state).denied.insert(path);
        self
    } // End of fn denying_changes_to.

    /// Reports `folder` as unreadable in every listing (as a standard user sees some
    /// `\Microsoft\` folders).
    #[must_use]
    pub fn with_unreadable_folder(self, folder: &str) -> Self {
        lock(&self.state)
            .unreadable_folders
            .push(WideText::from_str_units(folder));
        self
    } // End of fn with_unreadable_folder.

    /// Changes a task's state behind Candor's back (simulates drift).
    pub fn set_externally(&self, path: &TaskPath, task_state: TaskState) {
        if let Some(task) = lock(&self.state).tasks.get_mut(path) {
            task.state = task_state;
        } // End of if let task.
    } // End of fn set_externally.

    /// Every state change Candor made, in order.
    #[must_use]
    pub fn changes(&self) -> Vec<(TaskPath, TaskState)> {
        lock(&self.state).changes.clone()
    } // End of fn changes.

    /// The own tasks registered and not deleted.
    #[must_use]
    pub fn own_tasks(&self) -> Vec<OwnTaskSpec> {
        lock(&self.state).own.values().cloned().collect()
    } // End of fn own_tasks.
} // End of impl FakeTaskStore.

/// The author Candor writes on its own tasks (the real store's `OWN_TASK_AUTHOR`).
const OWN_TASK_AUTHOR: &str = "Candor";

/// True when a scripted task at `path` was registered by another author.
fn is_foreign_task(state: &Mutex<TaskStoreState>, path: &TaskPath) -> bool {
    let own_author = WideText::from_str_units(OWN_TASK_AUTHOR);

    lock(state)
        .tasks
        .get(path)
        .is_some_and(|task| task.author.as_ref() != Some(&own_author))
} // End of fn is_foreign_task.

/// An error naming a task.
fn task_error(operation: OsOperation, path: &TaskPath, kind: OsErrorKind) -> OsError {
    OsError::new(operation, OsTarget::Task(path.0.to_string_lossy()), kind)
} // End of fn task_error.

impl TaskStore for FakeTaskStore {
    fn tasks(&self, _cancel: &CancelToken) -> Result<TaskListing, OsError> {
        let state = lock(&self.state);
        let tasks: Vec<ScheduledTaskInfo> = state.tasks.values().cloned().collect();
        let unreadable_folders: Vec<WideText> = state.unreadable_folders.clone();

        Ok(TaskListing {
            tasks,
            unreadable_folders,
        })
    } // End of fn tasks.

    fn state(&self, path: &TaskPath) -> Result<TaskState, OsError> {
        lock(&self.state)
            .tasks
            .get(path)
            .map(|task| task.state)
            .ok_or_else(|| task_error(OsOperation::ListTasks, path, OsErrorKind::NotFound))
    } // End of fn state.

    fn set_state(&self, path: &TaskPath, task_state: TaskState) -> Result<(), OsError> {
        let mut state = lock(&self.state);
        let is_denied = state.denied.contains(path);

        if is_denied {
            return Err(task_error(
                OsOperation::ChangeTask,
                path,
                OsErrorKind::AccessDenied,
            ));
        } // End of if is_denied.

        let Some(task) = state.tasks.get_mut(path) else {
            return Err(task_error(
                OsOperation::ChangeTask,
                path,
                OsErrorKind::NotFound,
            ));
        }; // End of let-else task.

        task.state = task_state;
        state.changes.push((path.clone(), task_state));
        Ok(())
    } // End of fn set_state.

    /// Like the real store, refuses a path outside the own folders and a scripted task of
    /// another author at the path (Candor never replaces a task it did not register).
    fn register_own(&self, spec: &OwnTaskSpec) -> Result<(), OsError> {
        let is_foreign = !spec.path.is_own() || is_foreign_task(&self.state, &spec.path);

        if is_foreign {
            return Err(task_error(
                OsOperation::RegisterTask,
                &spec.path,
                OsErrorKind::Unsupported,
            ));
        } // End of if is_foreign.

        lock(&self.state)
            .own
            .insert(spec.path.clone(), spec.clone());
        Ok(())
    } // End of fn register_own.

    /// Like the real store, refuses a path outside the own folders and a scripted task of
    /// another author at the path (Candor never deletes a task it did not register).
    fn delete_own(&self, path: &TaskPath) -> Result<(), OsError> {
        let is_foreign = !path.is_own() || is_foreign_task(&self.state, path);

        if is_foreign {
            return Err(task_error(
                OsOperation::RegisterTask,
                path,
                OsErrorKind::Unsupported,
            ));
        } // End of if is_foreign.

        let removed: Option<OwnTaskSpec> = lock(&self.state).own.remove(path);

        removed
            .map(|_| ())
            .ok_or_else(|| task_error(OsOperation::RegisterTask, path, OsErrorKind::NotFound))
    } // End of fn delete_own.
} // End of impl TaskStore for FakeTaskStore.

/// A scripted [`SignatureVerifier`]; unknown files are unsigned.
#[derive(Debug, Default)]
pub struct FakeSignatureVerifier {
    signatures: Mutex<BTreeMap<PathBuf, SignatureInfo>>,
} // End of struct FakeSignatureVerifier.

impl FakeSignatureVerifier {
    /// A verifier that reports every file unsigned.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Reports `file` as trusted and signed by `signer`.
    #[must_use]
    pub fn with_trusted(self, file: impl Into<PathBuf>, signer: &str) -> Self {
        let info = SignatureInfo {
            status: SignatureStatus::Trusted,
            signer: Some(signer.to_owned()),
            catalog_signed: false,
            revocation: RevocationCheck::NotChecked,
        };

        lock(&self.signatures).insert(file.into(), info);
        self
    } // End of fn with_trusted.
} // End of impl FakeSignatureVerifier.

impl SignatureVerifier for FakeSignatureVerifier {
    fn verify(&self, file: &Path, _cancel: &CancelToken) -> Result<SignatureInfo, OsError> {
        let unsigned = SignatureInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            catalog_signed: false,
            revocation: RevocationCheck::NotChecked,
        };

        Ok(lock(&self.signatures)
            .get(file)
            .cloned()
            .unwrap_or(unsigned))
    } // End of fn verify.
} // End of impl SignatureVerifier for FakeSignatureVerifier.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::ServiceRunState;

    fn service(name: &str, start_type: ServiceStartType) -> ServiceEntry {
        ServiceEntry {
            name: WideText::from_str_units(name),
            display_name: WideText::from_str_units(name),
            binary_path: None,
            start: ServiceStartConfig {
                start_type,
                delayed_auto_start: false,
            },
            state: ServiceRunState::Stopped,
        }
    } // End of fn service.

    fn disabled() -> ServiceStartConfig {
        ServiceStartConfig {
            start_type: ServiceStartType::Disabled,
            delayed_auto_start: false,
        }
    } // End of fn disabled.

    #[test]
    fn a_service_now_on_system_or_boot_start_is_refused() {
        for current in [ServiceStartType::System, ServiceStartType::Boot] {
            let store = FakeServiceStore::new()
                .with_service(service("disk", current))
                .as_admin();
            let name = WideText::from_str_units("disk");
            let error = store.set_start_config(&name, disabled()).unwrap_err();

            assert_eq!(error.kind(), OsErrorKind::Unsupported);
            assert_eq!(store.start_config(&name).unwrap().start_type, current);
            assert!(store.changes().is_empty());
        } // End of for current.
    } // End of fn a_service_now_on_system_or_boot_start_is_refused.

    #[test]
    fn a_win32_service_on_manual_start_is_changed() {
        let store = FakeServiceStore::new()
            .with_service(service("BDESVC", ServiceStartType::Demand))
            .as_admin();
        let name = WideText::from_str_units("BDESVC");

        store.set_start_config(&name, disabled()).unwrap();

        assert_eq!(store.start_config(&name).unwrap(), disabled());
        assert_eq!(store.changes().len(), 1);
    } // End of fn a_win32_service_on_manual_start_is_changed.

    fn scripted_task(path: &TaskPath, author: &str) -> ScheduledTaskInfo {
        ScheduledTaskInfo {
            path: path.clone(),
            state: TaskState::Enabled,
            hidden: false,
            author: Some(WideText::from_str_units(author)),
            actions: Vec::new(),
            triggers: Vec::new(),
        }
    } // End of fn scripted_task.

    fn own_spec(path: &TaskPath) -> OwnTaskSpec {
        OwnTaskSpec {
            path: path.clone(),
            program: PathBuf::from(r"D:\Candor\candor.exe"),
            arguments: WideText::from_str_units("scan --report-only"),
            schedule: None,
        }
    } // End of fn own_spec.

    #[test]
    fn a_task_of_another_author_in_an_own_folder_is_neither_replaced_nor_deleted() {
        let path = TaskPath(WideText::from_str_units(r"\Candor\Scan"));
        let store = FakeTaskStore::new().with_task(scripted_task(&path, "Someone"));

        let replaced = store.register_own(&own_spec(&path)).unwrap_err();
        let deleted = store.delete_own(&path).unwrap_err();

        assert_eq!(replaced.kind(), OsErrorKind::Unsupported);
        assert_eq!(deleted.kind(), OsErrorKind::Unsupported);
        assert!(store.own_tasks().is_empty());
    } // End of fn a_task_of_another_author_in_an_own_folder_is_neither_replaced_nor_deleted.

    #[test]
    fn an_own_task_is_registered_and_deleted() {
        let path = TaskPath(WideText::from_str_units(r"\Candor\Scan"));
        let store = FakeTaskStore::new().with_task(scripted_task(&path, OWN_TASK_AUTHOR));

        store.register_own(&own_spec(&path)).unwrap();
        assert_eq!(store.own_tasks().len(), 1);
        store.delete_own(&path).unwrap();
        assert!(store.own_tasks().is_empty());
    } // End of fn an_own_task_is_registered_and_deleted.
} // End of mod tests.
