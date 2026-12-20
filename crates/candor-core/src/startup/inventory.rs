//! The startup inventory (PLAN.md D.1): every Run, RunOnce and Startup-folder entry, service,
//! scheduled task and browser extension, read through the `candor-os` traits, with publisher,
//! decoded approval state, risk (D.4) and whether Candor may change it. Reading never writes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use candor_fs_parsers::startup_approved::{self, ApprovedState};
use candor_os::{
    CancelToken, FileTime, Limitation, LimitationSeverity, Message, OsError, RegistryView,
    ScheduledTaskInfo, ServiceEntry, ServiceListing, ServiceStartType, ServiceStore,
    SignatureVerifier, StartupEntry, StartupListing, StartupScope, StartupSource,
    StartupSourceIssue, StartupStore, TaskListing, TaskStore, ToMessage, WideText,
};

use super::extensions::scan_extensions;
use super::ids;
use super::model::{
    ApprovalState, CommandTarget, ItemControl, ItemState, Publisher, StartupInventory, StartupItem,
    StartupItemKind,
};
use super::risk::RiskSubject;
use super::targets::{
    command_target, file_target, has_remote_or_device_prefix, shortcut_target, task_command,
    task_target, verifiable_program,
};
use super::text::item_id;
use crate::error::CoreError;
use crate::limitation::needs_elevation;

/// The OS access the startup module needs. Every field is read-only except through a care
/// plan executed elsewhere; the inventory never writes.
#[derive(Clone, Copy)]
pub struct StartupDeps<'a> {
    /// Run, RunOnce and Startup-folder entries, approval values, browser files, boot events.
    pub startup: &'a dyn StartupStore,
    /// Services and their start configuration.
    pub services: &'a dyn ServiceStore,
    /// Scheduled tasks.
    pub tasks: &'a dyn TaskStore,
    /// Authenticode signatures (no network access).
    pub signatures: &'a dyn SignatureVerifier,
    /// Environment variables (name, value) used to expand `%NAME%` for display and to locate
    /// programs whose signature is read; never written anywhere.
    pub environment: &'a [(WideText, WideText)],
} // End of struct StartupDeps.

impl std::fmt::Debug for StartupDeps<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StartupDeps")
            .field("environment_variables", &self.environment.len())
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for StartupDeps.

/// Lists every startup item with its publisher, state, risk and control, and what could not
/// be read (unreadable sources, an incomplete service list, unreadable task folders,
/// unparsable browser files, and boot-time history, which needs administrator rights).
///
/// # Errors
///
/// [`CoreError::Cancelled`] when `cancel` fires. OS failures do not fail the inventory: each
/// becomes a [`Limitation`].
pub fn inventory(
    deps: &StartupDeps<'_>,
    cancel: &CancelToken,
) -> Result<StartupInventory, CoreError> {
    let mut collector = Collector::new(deps, cancel);

    collector.collect_entries()?;
    collector.collect_services()?;
    collector.collect_tasks()?;
    collector.collect_extensions()?;
    collector.note_boot_events();

    Ok(collector.finish())
} // End of fn inventory.

/// Decodes an approval value (`None` = absent = Windows runs the entry).
#[must_use]
pub(crate) fn decode_approval(value: Option<&[u8]>) -> ApprovalState {
    let Some(bytes) = value else {
        return ApprovalState::NotSet;
    }; // End of let-else bytes.

    match startup_approved::decode(bytes) {
        ApprovedState::Enabled { .. } => ApprovalState::Enabled,
        ApprovedState::Disabled { disabled_at } => {
            let has_time = disabled_at != 0;

            ApprovalState::Disabled {
                disabled_at: has_time.then_some(FileTime(disabled_at)),
            }
        }
        ApprovedState::Unknown => ApprovalState::Unknown,
    } // End of match decode.
} // End of fn decode_approval.

/// Accumulates items and limitations; caches signatures per program path.
struct Collector<'d, 'a> {
    deps: &'d StartupDeps<'a>,
    cancel: &'d CancelToken,
    items: Vec<StartupItem>,
    limitations: Vec<Limitation>,
    publishers: BTreeMap<PathBuf, Publisher>,
} // End of struct Collector.

impl<'d, 'a> Collector<'d, 'a> {
    /// An empty collector.
    fn new(deps: &'d StartupDeps<'a>, cancel: &'d CancelToken) -> Self {
        Self {
            deps,
            cancel,
            items: Vec::new(),
            limitations: Vec::new(),
            publishers: BTreeMap::new(),
        }
    } // End of fn new.

    /// The inventory.
    fn finish(self) -> StartupInventory {
        StartupInventory {
            items: self.items,
            limitations: self.limitations,
        }
    } // End of fn finish.

    /// Fails with [`CoreError::Cancelled`] once `cancel` fired.
    fn check_cancel(&self) -> Result<(), CoreError> {
        let is_cancelled = self.cancel.is_cancelled();

        if is_cancelled {
            return Err(CoreError::Cancelled);
        } // End of if is_cancelled.

        Ok(())
    } // End of fn check_cancel.

    /// Records a failed listing as a limitation (a cancelled one stops the inventory).
    fn listing_failed(&mut self, error: &OsError, what: &'static str) -> Result<(), CoreError> {
        let is_cancelled = error.is_cancelled();

        if is_cancelled {
            return Err(CoreError::Cancelled);
        } // End of if is_cancelled.

        let limitation = Limitation::new(
            Message::new(what),
            error.to_message(),
            LimitationSeverity::Unavailable,
        );

        self.limitations.push(limitation);
        Ok(())
    } // End of fn listing_failed.

    /// Run, RunOnce and Startup-folder entries.
    fn collect_entries(&mut self) -> Result<(), CoreError> {
        let listing: StartupListing = match self.deps.startup.entries(self.cancel) {
            Ok(listing) => listing,
            Err(error) => return self.listing_failed(&error, ids::LIMIT_ENTRIES_UNREADABLE),
        }; // End of match entries.

        for issue in &listing.issues {
            self.add_source_issue(issue)?;
        } // End of for issue.

        for entry in &listing.entries {
            self.check_cancel()?;
            let item: StartupItem = self.entry_item(entry)?;

            self.items.push(item);
        } // End of for entry.

        Ok(())
    } // End of fn collect_entries.

    /// One unreadable startup source.
    fn add_source_issue(&mut self, issue: &StartupSourceIssue) -> Result<(), CoreError> {
        let is_cancelled = issue.error.is_cancelled();

        if is_cancelled {
            return Err(CoreError::Cancelled);
        } // End of if is_cancelled.

        let what = Message::new(ids::LIMIT_SOURCE_UNREADABLE)
            .with_arg("source", source_prefix(&issue.source));
        let limitation =
            Limitation::new(what, issue.error.to_message(), LimitationSeverity::Partial);

        self.limitations.push(limitation);
        Ok(())
    } // End of fn add_source_issue.

    /// One Run, RunOnce or Startup-folder item.
    fn entry_item(&mut self, entry: &StartupEntry) -> Result<StartupItem, CoreError> {
        let (kind, scope) = entry_kind(&entry.source);
        let (target, notes) = self.entry_target(entry);
        let publisher: Publisher = self.publisher_of(target.as_ref())?;
        let state: ItemState = entry_state(entry);
        let control: ItemControl = entry_control(entry, scope, &state);

        Ok(StartupItem {
            id: item_id(&source_prefix(&entry.source), &entry.name),
            kind,
            scope,
            name: entry.name.clone(),
            display_name: entry.name.to_string_lossy(),
            command: entry.command.clone(),
            target,
            publisher,
            state,
            risk: RiskSubject::of_entry(scope).risk(),
            control,
            notes,
        })
    } // End of fn entry_item.

    /// What an entry starts, with a note when its command or shortcut cannot be read.
    fn entry_target(&self, entry: &StartupEntry) -> (Option<CommandTarget>, Vec<Message>) {
        let environment: &[(WideText, WideText)] = self.deps.environment;

        if let Some(command) = entry.command.as_ref() {
            let target: Option<CommandTarget> = command_target(command, environment);

            return with_note(target, ids::NOTE_COMMAND_UNPARSED);
        } // End of if let command.

        if let Some(bytes) = entry.shortcut.as_ref() {
            let target: Option<CommandTarget> = shortcut_target(bytes, entry.file_path.as_deref());

            return with_note(target, ids::NOTE_SHORTCUT_UNREADABLE);
        } // End of if let bytes.

        let target: Option<CommandTarget> = entry.file_path.clone().map(file_target);

        (target, Vec::new())
    } // End of fn entry_target.

    /// Services, with the incomplete-list and unreadable-configuration limitations.
    fn collect_services(&mut self) -> Result<(), CoreError> {
        let listing: ServiceListing = match self.deps.services.services(self.cancel) {
            Ok(listing) => listing,
            Err(error) => return self.listing_failed(&error, ids::LIMIT_SERVICES_UNREADABLE),
        }; // End of match services.

        self.add_service_limitations(&listing);

        for service in &listing.services {
            self.check_cancel()?;
            let item: StartupItem = self.service_item(service)?;

            self.items.push(item);
        } // End of for service.

        Ok(())
    } // End of fn collect_services.

    /// "The list may be incomplete" and unreadable configurations.
    fn add_service_limitations(&mut self, listing: &ServiceListing) {
        if listing.possibly_incomplete {
            let limitation = Limitation::new(
                Message::new(ids::LIST_MAY_BE_INCOMPLETE),
                Message::new(ids::LIST_INCOMPLETE_WHY),
                LimitationSeverity::Partial,
            );

            self.limitations.push(limitation);
        } // End of if possibly_incomplete.

        let unreadable: usize = listing.config_unreadable.len();
        let has_unreadable = unreadable > 0;

        if has_unreadable {
            self.limitations
                .push(refused_count(ids::LIMIT_SERVICE_CONFIG, unreadable));
        } // End of if has_unreadable.
    } // End of fn add_service_limitations.

    /// One service item (Advanced; boot and system drivers reported only).
    fn service_item(&mut self, service: &ServiceEntry) -> Result<StartupItem, CoreError> {
        let target: Option<CommandTarget> = service
            .binary_path
            .as_ref()
            .and_then(|path| command_target(path, self.deps.environment));
        let has_unparsed = service.binary_path.is_some() && target.is_none();
        let notes: Vec<Message> = note_if(has_unparsed, ids::NOTE_COMMAND_UNPARSED);
        let publisher: Publisher = self.publisher_of(target.as_ref())?;
        let display_name: String = display_or_name(&service.display_name, &service.name);

        Ok(StartupItem {
            id: item_id("service", &service.name),
            kind: StartupItemKind::Service,
            scope: StartupScope::Machine,
            name: service.name.clone(),
            display_name,
            command: service.binary_path.clone(),
            target,
            publisher,
            state: ItemState::Service {
                start: service.start,
                running: service.state,
            },
            risk: RiskSubject::Service.risk(),
            control: service_control(service),
            notes,
        })
    } // End of fn service_item.

    /// Scheduled tasks, with unreadable folders as a limitation.
    fn collect_tasks(&mut self) -> Result<(), CoreError> {
        let listing: TaskListing = match self.deps.tasks.tasks(self.cancel) {
            Ok(listing) => listing,
            Err(error) => return self.listing_failed(&error, ids::LIMIT_TASKS_UNREADABLE),
        }; // End of match tasks.

        let unreadable: usize = listing.unreadable_folders.len();
        let has_unreadable = unreadable > 0;

        if has_unreadable {
            self.limitations
                .push(refused_count(ids::LIMIT_TASK_FOLDERS, unreadable));
        } // End of if has_unreadable.

        for task in &listing.tasks {
            self.check_cancel()?;
            let item: StartupItem = self.task_item(task)?;

            self.items.push(item);
        } // End of for task.

        Ok(())
    } // End of fn collect_tasks.

    /// One task item (Advanced under `\Microsoft\`, else Review).
    fn task_item(&mut self, task: &ScheduledTaskInfo) -> Result<StartupItem, CoreError> {
        let target: Option<CommandTarget> = task_target(&task.actions, self.deps.environment);
        let publisher: Publisher = self.publisher_of(target.as_ref())?;
        let notes: Vec<Message> = note_if(task.hidden, ids::NOTE_HIDDEN_TASK);

        Ok(StartupItem {
            id: item_id("task", &task.path.0),
            kind: StartupItemKind::Task,
            scope: StartupScope::Machine,
            name: task.path.0.clone(),
            display_name: task.path.0.to_string_lossy(),
            command: task_command(&task.actions),
            target,
            publisher,
            state: ItemState::Task {
                task_state: task.state,
                hidden: task.hidden,
            },
            risk: RiskSubject::of_task(&task.path).risk(),
            control: ItemControl::Task {
                path: task.path.clone(),
                current: task.state,
            },
            notes,
        })
    } // End of fn task_item.

    /// Browser extensions (reported only).
    fn collect_extensions(&mut self) -> Result<(), CoreError> {
        match self.deps.startup.browser_files(self.cancel) {
            Ok(files) => {
                self.check_cancel()?;
                let scan = scan_extensions(&files);

                self.items.extend(scan.items);
                self.limitations.extend(scan.limitations);
                Ok(())
            }
            Err(error) => self.listing_failed(&error, ids::LIMIT_EXTENSIONS_UNREADABLE),
        } // End of match browser_files.
    } // End of fn collect_extensions.

    /// Boot-time history is read only through the elevated helper; the inventory says so.
    fn note_boot_events(&mut self) {
        let limitation: Limitation = needs_elevation(Message::new(ids::LIMIT_BOOT_EVENTS));

        self.limitations.push(limitation);
    } // End of fn note_boot_events.

    /// The publisher of `target`'s program, read once per path.
    fn publisher_of(&mut self, target: Option<&CommandTarget>) -> Result<Publisher, CoreError> {
        let Some(target) = target else {
            return Ok(not_checked(ids::PUBLISHER_REASON_NO_PATH));
        }; // End of let-else target.

        let is_remote = has_remote_or_device_prefix(&target.expanded);

        if is_remote {
            return Ok(not_checked(ids::PUBLISHER_REASON_NETWORK));
        } // End of if is_remote.

        let Some(program) = verifiable_program(target) else {
            return Ok(not_checked(ids::PUBLISHER_REASON_NO_PATH));
        }; // End of let-else program.

        if let Some(known) = self.publishers.get(program) {
            return Ok(known.clone());
        } // End of if let known.

        let publisher: Publisher = self.verify(program)?;

        self.publishers
            .insert(program.to_path_buf(), publisher.clone());
        Ok(publisher)
    } // End of fn publisher_of.

    /// Reads one program's signature.
    fn verify(&self, program: &Path) -> Result<Publisher, CoreError> {
        self.check_cancel()?;

        match self.deps.signatures.verify(program, self.cancel) {
            Ok(info) => Ok(Publisher::from_signature(&info)),
            Err(error) if error.is_cancelled() => Err(CoreError::Cancelled),
            Err(error) => Ok(Publisher::NotChecked {
                reason: error.to_message(),
            }),
        } // End of match verify.
    } // End of fn verify.
} // End of impl Collector.

/// The kind and scope of an entry source.
fn entry_kind(source: &StartupSource) -> (StartupItemKind, StartupScope) {
    match *source {
        StartupSource::Run { scope, .. } => (StartupItemKind::Run, scope),
        StartupSource::RunOnce { scope, .. } => (StartupItemKind::RunOnce, scope),
        StartupSource::StartupFolder { scope } => (StartupItemKind::StartupFolder, scope),
    } // End of match source.
} // End of fn entry_kind.

/// The id prefix of a source (`run:user:native`, `run-once:machine:wow6432`, `folder:user`).
fn source_prefix(source: &StartupSource) -> String {
    match *source {
        StartupSource::Run { scope, view } => {
            format!("run:{}:{}", scope_tag(scope), view_tag(view))
        }
        StartupSource::RunOnce { scope, view } => {
            format!("run-once:{}:{}", scope_tag(scope), view_tag(view))
        }
        StartupSource::StartupFolder { scope } => format!("folder:{}", scope_tag(scope)),
    } // End of match source.
} // End of fn source_prefix.

/// `user` or `machine`.
fn scope_tag(scope: StartupScope) -> &'static str {
    match scope {
        StartupScope::User => "user",
        StartupScope::Machine => "machine",
    } // End of match scope.
} // End of fn scope_tag.

/// `native` or `wow6432`.
fn view_tag(view: RegistryView) -> &'static str {
    match view {
        RegistryView::Native => "native",
        RegistryView::Wow6432 => "wow6432",
    } // End of match view.
} // End of fn view_tag.

/// The state of an entry: RunOnce has no approval value; others carry the decoded one.
fn entry_state(entry: &StartupEntry) -> ItemState {
    match entry.source {
        StartupSource::RunOnce { .. } => ItemState::NoApprovalValue,
        StartupSource::Run { .. } | StartupSource::StartupFolder { .. } => ItemState::Approval {
            approval: decode_approval(entry.approved.as_deref()),
        },
    } // End of match entry.source.
} // End of fn entry_state.

/// How an entry may change: only a current-user entry with a known slot and a known
/// approval format is written (D.3, D.4); every other entry is reported only.
fn entry_control(entry: &StartupEntry, scope: StartupScope, state: &ItemState) -> ItemControl {
    let is_run_once = matches!(entry.source, StartupSource::RunOnce { .. });
    let is_machine = scope == StartupScope::Machine;
    let is_unknown = matches!(
        state,
        ItemState::Approval {
            approval: ApprovalState::Unknown
        }
    );

    match entry.approved_slot.as_ref() {
        _ if is_run_once => report_only(ids::REPORT_ONLY_RUN_ONCE, None),
        _ if is_machine => report_only(
            ids::REPORT_ONLY_MACHINE_SCOPE,
            Some(ids::HOW_SETTINGS_STARTUP_APPS),
        ),
        None => report_only(ids::REPORT_ONLY_NO_SLOT, None),
        Some(slot) if is_machine_slot(slot.scope) => report_only(
            ids::REPORT_ONLY_MACHINE_SCOPE,
            Some(ids::HOW_SETTINGS_STARTUP_APPS),
        ),
        Some(_) if is_unknown => report_only(
            ids::REPORT_ONLY_UNKNOWN_STATE,
            Some(ids::HOW_SETTINGS_STARTUP_APPS),
        ),
        Some(slot) => ItemControl::StartupApproved {
            slot: slot.clone(),
            current: entry.approved.clone(),
        },
    } // End of match approved_slot.
} // End of fn entry_control.

/// True for a slot under HKLM.
fn is_machine_slot(scope: StartupScope) -> bool {
    scope == StartupScope::Machine
} // End of fn is_machine_slot.

/// How a service may change: boot and system drivers never; others by start type.
fn service_control(service: &ServiceEntry) -> ItemControl {
    let is_driver = is_driver_start(service.start.start_type);

    if is_driver {
        report_only(ids::REPORT_ONLY_DRIVER, None)
    } else {
        ItemControl::Service {
            name: service.name.clone(),
            current: service.start,
        }
    } // End of if is_driver.
} // End of fn service_control.

/// True for the boot and system start types (drivers Windows needs to start).
pub(crate) fn is_driver_start(start_type: ServiceStartType) -> bool {
    matches!(
        start_type,
        ServiceStartType::Boot | ServiceStartType::System
    )
} // End of fn is_driver_start.

/// A report-only control.
fn report_only(why: &'static str, how: Option<&'static str>) -> ItemControl {
    ItemControl::ReportOnly {
        why: Message::new(why),
        how: how.map(Message::new),
    }
} // End of fn report_only.

/// A publisher that was not checked for `reason`.
fn not_checked(reason: &'static str) -> Publisher {
    Publisher::NotChecked {
        reason: Message::new(reason),
    }
} // End of fn not_checked.

/// `target` with `note` when it is missing.
fn with_note(
    target: Option<CommandTarget>,
    note: &'static str,
) -> (Option<CommandTarget>, Vec<Message>) {
    let notes: Vec<Message> = note_if(target.is_none(), note);

    (target, notes)
} // End of fn with_note.

/// `[note]` when `condition` holds, else nothing.
fn note_if(condition: bool, note: &'static str) -> Vec<Message> {
    if condition {
        vec![Message::new(note)]
    } else {
        Vec::new()
    } // End of if condition.
} // End of fn note_if.

/// The display name, or the exact name when the display name is empty.
fn display_or_name(display_name: &WideText, name: &WideText) -> String {
    let has_display_name = !display_name.is_empty();

    if has_display_name {
        display_name.to_string_lossy()
    } else {
        name.to_string_lossy()
    } // End of if has_display_name.
} // End of fn display_or_name.

/// "`count` ... could not be read" because Windows refused the query.
fn refused_count(what: &'static str, count: usize) -> Limitation {
    let count_value: u64 = u64::try_from(count).unwrap_or(u64::MAX);
    let message = Message::new(what).with_arg("count", count_value);

    Limitation::new(
        message,
        Message::new(ids::LIMIT_REFUSED_WHY),
        LimitationSeverity::Partial,
    )
} // End of fn refused_count.
