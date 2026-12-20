//! Shared fixtures of the startup tests: entry, service and task builders, a fake machine
//! (the `candor-testkit` fakes behind one [`StartupDeps`]) and an executor stand-in that
//! applies a plan's actions through the fakes exactly as the care executor would (read,
//! compare with `previous`, write, read back) and returns the change records.

#![allow(
    dead_code,
    reason = "each test binary uses a different part of the support"
)]
#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

use candor_core::care::{
    CareAction, CarePlan, ChangeRecord, ChangeStatus, CurrentValue, care_plan_hash,
};
use candor_core::startup::StartupDeps;
use candor_os::{
    ApprovedKind, ApprovedSlot, FileTime, RegistryView, ScheduledTaskInfo, ServiceEntry,
    ServiceRunState, ServiceStartConfig, ServiceStartType, ServiceStore, StartupEntry,
    StartupScope, StartupSource, StartupStore, TaskAction, TaskPath, TaskState, TaskStore,
    WideText,
};
use candor_testkit::fakes::{
    FakeServiceStore, FakeSignatureVerifier, FakeStartupStore, FakeTaskStore,
};

/// The time plans are built at.
pub const NOW: FileTime = FileTime(133_800_000_000_000_000);

/// `value` as exact UTF-16.
pub fn text(value: &str) -> WideText {
    WideText::from_str_units(value)
} // End of fn text.

/// The 12 enabled bytes Task Manager writes (0x02, zeros).
pub fn enabled_bytes() -> Vec<u8> {
    vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
} // End of fn enabled_bytes.

/// The 12 bytes of an entry disabled at FILETIME `at`.
pub fn disabled_bytes(at: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = vec![3, 0, 0, 0];

    bytes.extend_from_slice(&at.to_le_bytes());
    bytes
} // End of fn disabled_bytes.

/// A current-user `StartupApproved\Run` slot.
pub fn user_slot(name: &str) -> ApprovedSlot {
    ApprovedSlot {
        scope: StartupScope::User,
        kind: ApprovedKind::Run,
        value_name: text(name),
    }
} // End of fn user_slot.

/// A Run entry of `scope` with its approval value.
pub fn run_entry(
    scope: StartupScope,
    name: &str,
    command: &str,
    approved: Option<Vec<u8>>,
) -> StartupEntry {
    StartupEntry {
        source: StartupSource::Run {
            scope,
            view: RegistryView::Native,
        },
        name: text(name),
        command: Some(text(command)),
        file_path: None,
        shortcut: None,
        approved_slot: Some(ApprovedSlot {
            scope,
            kind: ApprovedKind::Run,
            value_name: text(name),
        }),
        approved,
    }
} // End of fn run_entry.

/// A RunOnce entry (no approval value).
pub fn run_once_entry(name: &str, command: &str) -> StartupEntry {
    StartupEntry {
        source: StartupSource::RunOnce {
            scope: StartupScope::User,
            view: RegistryView::Native,
        },
        name: text(name),
        command: Some(text(command)),
        file_path: None,
        shortcut: None,
        approved_slot: None,
        approved: None,
    }
} // End of fn run_once_entry.

/// A service.
pub fn service(name: &str, start_type: ServiceStartType, binary: &str) -> ServiceEntry {
    ServiceEntry {
        name: text(name),
        display_name: text(&format!("{name} display")),
        binary_path: Some(text(binary)),
        start: ServiceStartConfig {
            start_type,
            delayed_auto_start: false,
        },
        state: ServiceRunState::Stopped,
    }
} // End of fn service.

/// A task at `path` running `program`.
pub fn task(path: &str, state: TaskState, program: &str) -> ScheduledTaskInfo {
    ScheduledTaskInfo {
        path: TaskPath(text(path)),
        state,
        hidden: false,
        author: None,
        actions: vec![TaskAction {
            program: text(program),
            arguments: None,
        }],
        triggers: Vec::new(),
    }
} // End of fn task.

/// The fakes of one machine.
#[derive(Debug, Default)]
pub struct Machine {
    /// Run, RunOnce, Startup folders, approval values.
    pub startup: FakeStartupStore,
    /// Services (admin, as inside the elevated helper).
    pub services: FakeServiceStore,
    /// Scheduled tasks.
    pub tasks: FakeTaskStore,
    /// Signatures.
    pub signatures: FakeSignatureVerifier,
    /// Environment variables.
    pub environment: Vec<(WideText, WideText)>,
} // End of struct Machine.

impl Machine {
    /// The deps over these fakes.
    pub fn deps(&self) -> StartupDeps<'_> {
        StartupDeps {
            startup: &self.startup,
            services: &self.services,
            tasks: &self.tasks,
            signatures: &self.signatures,
            environment: &self.environment,
        }
    } // End of fn deps.

    /// The current value of the setting `action` changes.
    pub fn current(&self, action: &CareAction) -> CurrentValue {
        match action {
            CareAction::StartupApproved { slot, .. } => {
                CurrentValue::Approved(self.startup.read_approved(slot).expect("read approved"))
            }
            CareAction::ServiceStart { service, .. } => {
                CurrentValue::Service(self.services.start_config(service).expect("read service"))
            }
            CareAction::TaskState { task, .. } => {
                CurrentValue::Task(self.tasks.state(task).expect("read task"))
            }
            CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => {
                panic!("not a startup action")
            }
        } // End of match action.
    } // End of fn current.

    /// Writes the `new` value of `action`.
    fn write(&self, action: &CareAction) {
        match action {
            CareAction::StartupApproved { slot, new, .. } => self
                .startup
                .write_approved(slot, new.as_deref())
                .expect("write approved"),
            CareAction::ServiceStart { service, new, .. } => self
                .services
                .set_start_config(service, *new)
                .expect("write service"),
            CareAction::TaskState { task, new, .. } => {
                self.tasks.set_state(task, *new).expect("write task");
            }
            CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => {
                panic!("not a startup action")
            }
        } // End of match action.
    } // End of fn write.

    /// Applies every item of `plan` as the executor would and returns the records; an item
    /// whose current value is not its `previous` is recorded `Drifted` and not written.
    /// Record ids continue after `first_id`.
    pub fn apply(&self, plan: &CarePlan, first_id: i64) -> Vec<ChangeRecord> {
        let hash = care_plan_hash(plan).expect("hash");
        let mut records: Vec<ChangeRecord> = Vec::with_capacity(plan.items.len());
        for (next_id, item) in (first_id..).zip(plan.items.iter()) {
            let before: CurrentValue = self.current(&item.action);
            let is_expected = item.action.expects(&before);
            let status: ChangeStatus = if is_expected {
                self.write(&item.action);
                let after: CurrentValue = self.current(&item.action);

                assert!(item.action.wrote(&after), "read back after write");
                ChangeStatus::Applied
            } else {
                ChangeStatus::Drifted
            }; // End of if is_expected.

            records.push(ChangeRecord {
                id: next_id,
                plan_hash: hash,
                item: item.id,
                title: item.title.clone(),
                action: item.action.clone(),
                status,
                recorded_at: NOW,
                updated_at: NOW,
                tool_version: "test".to_owned(),
                undo_of: None,
            });
        } // End of for item.

        records
    } // End of fn apply.
} // End of impl Machine.
