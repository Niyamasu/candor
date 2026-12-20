//! Startup properties (D7, D8, D9): `StartupApproved` values round trip through plan and undo;
//! undo of any recorded change restores the exact previous bytes or value; a drifted value is
//! detected and never overwritten. Everything runs against the `candor-testkit` fakes.

#![forbid(unsafe_code)]

mod p3_startup_support;

use candor_core::care::{CareAction, CarePlan, ChangeRecord, ChangeStatus, CurrentValue};
use candor_core::cleaning::{ItemId, PlanHash};
use candor_core::startup::{
    ApprovalState, ItemState, StartupInventory, StartupItemId, Toggle, inventory, plan_toggle,
    plan_undo,
};
use candor_fs_parsers::startup_approved::{encode_disabled, encode_enabled};
use candor_os::{
    CancelToken, FileTime, ServiceStartConfig, ServiceStartType, StartupScope, TaskPath, TaskState,
};
use candor_testkit::fakes::{FakeServiceStore, FakeStartupStore, FakeTaskStore};
use p3_startup_support::{Machine, NOW, run_entry, service, task, text, user_slot};
use proptest::prelude::*;

/// The entry every approval property uses.
const ENTRY: &str = "Prop";
/// The service every service property uses.
const SERVICE: &str = "PropSvc";
/// The task every task property uses.
const TASK: &str = r"\Vendor\PropTask";

/// A valid approval value or none: absent, 0x02, 0x06 or 0x03 with a time.
fn valid_approval() -> impl Strategy<Value = Option<Vec<u8>>> {
    prop_oneof![
        Just(None),
        Just(Some(encode_enabled().to_vec())),
        Just(Some(vec![6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        (1_u64..u64::MAX).prop_map(|at| Some(encode_disabled(at).to_vec())),
    ]
} // End of fn valid_approval.

/// Any raw value or none (any length, any bytes).
fn any_value() -> impl Strategy<Value = Option<Vec<u8>>> {
    proptest::option::of(proptest::collection::vec(any::<u8>(), 0..20))
} // End of fn any_value.

/// A start configuration Candor may write (never a driver start type).
fn start_config() -> impl Strategy<Value = ServiceStartConfig> {
    (
        prop_oneof![
            Just(ServiceStartType::Auto),
            Just(ServiceStartType::Demand),
            Just(ServiceStartType::Disabled),
        ],
        any::<bool>(),
    )
        .prop_map(|(start_type, delayed_auto_start)| ServiceStartConfig {
            start_type,
            delayed_auto_start,
        })
} // End of fn start_config.

/// A task state.
fn task_state() -> impl Strategy<Value = TaskState> {
    prop_oneof![Just(TaskState::Enabled), Just(TaskState::Disabled)]
} // End of fn task_state.

/// A machine with the property entry, service and task in the given states.
fn machine(approved: Option<Vec<u8>>, start: ServiceStartConfig, state: TaskState) -> Machine {
    let mut entry_service = service(SERVICE, start.start_type, r"C:\prop.exe");

    entry_service.start = start;

    Machine {
        startup: FakeStartupStore::new().with_entry(run_entry(
            StartupScope::User,
            ENTRY,
            r"C:\prop.exe",
            approved,
        )),
        services: FakeServiceStore::new()
            .as_admin()
            .with_service(entry_service),
        tasks: FakeTaskStore::new().with_task(task(TASK, state, r"C:\prop.exe")),
        ..Machine::default()
    }
} // End of fn machine.

/// A recorded, applied change.
fn applied(id: i64, action: CareAction) -> ChangeRecord {
    ChangeRecord {
        id,
        plan_hash: PlanHash([0; 32]),
        item: ItemId(0),
        title: "prop".to_owned(),
        action,
        status: ChangeStatus::Applied,
        recorded_at: NOW,
        updated_at: NOW,
        tool_version: "test".to_owned(),
        undo_of: None,
    }
} // End of fn applied.

/// The three recorded changes `previous -> new` for the entry, the service and the task.
fn records(
    approved: (Option<Vec<u8>>, Option<Vec<u8>>),
    start: (ServiceStartConfig, ServiceStartConfig),
    state: (TaskState, TaskState),
) -> Vec<ChangeRecord> {
    vec![
        applied(
            1,
            CareAction::StartupApproved {
                slot: user_slot(ENTRY),
                previous: approved.0,
                new: approved.1,
            },
        ),
        applied(
            2,
            CareAction::ServiceStart {
                service: text(SERVICE),
                previous: start.0,
                new: start.1,
            },
        ),
        applied(
            3,
            CareAction::TaskState {
                task: TaskPath(text(TASK)),
                previous: state.0,
                new: state.1,
            },
        ),
    ]
} // End of fn records.

/// The current values of the three settings.
fn currents(machine: &Machine, records: &[ChangeRecord]) -> Vec<CurrentValue> {
    records
        .iter()
        .map(|record| machine.current(&record.action))
        .collect()
} // End of fn currents.

/// The previous values of the records, as current values.
fn previous_values(records: &[ChangeRecord]) -> Vec<CurrentValue> {
    records
        .iter()
        .filter_map(|record| record.action.reverse())
        .map(|reverse| match reverse {
            CareAction::StartupApproved { new, .. } => CurrentValue::Approved(new),
            CareAction::ServiceStart { new, .. } => CurrentValue::Service(new),
            CareAction::TaskState { new, .. } => CurrentValue::Task(new),
            CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => {
                unreachable!("startup actions only")
            }
        })
        .collect()
} // End of fn previous_values.

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// D8: whatever a recorded change wrote, undo puts back the exact previous bytes/values.
    #[test]
    fn undo_restores_the_exact_previous_value(
        approved in (any_value(), any_value()).prop_filter("a change", |(a, b)| a != b),
        start in (start_config(), start_config()).prop_filter("a change", |(a, b)| a != b),
        state in (task_state(), task_state()).prop_filter("a change", |(a, b)| a != b),
    ) {
        let machine: Machine = machine(approved.1.clone(), start.1, state.1);
        let recorded: Vec<ChangeRecord> = records(approved, start, state);
        let undo: CarePlan = plan_undo(&recorded, &machine.deps(), NOW).expect("undo plan");

        prop_assert_eq!(undo.items.len(), 3);
        prop_assert!(undo.items.iter().all(|item| !item.preselected));

        let undone: Vec<ChangeRecord> = machine.apply(&undo, 10);

        prop_assert!(undone.iter().all(|record| record.status == ChangeStatus::Applied));
        prop_assert_eq!(currents(&machine, &recorded), previous_values(&recorded));
    }

    /// D9: when the current value is neither what Candor wrote, undo plans nothing for it and
    /// nothing is written.
    #[test]
    fn drift_is_detected_and_never_overwritten(
        approved in (any_value(), any_value(), any_value())
            .prop_filter("new differs from drifted", |(_, new, drifted)| new != drifted),
        start in (start_config(), start_config(), start_config())
            .prop_filter("new differs from drifted", |(_, new, drifted)| new != drifted),
        previous_state in task_state(),
        new_state in task_state(),
    ) {
        let drifted_state = match new_state {
            TaskState::Enabled => TaskState::Disabled,
            TaskState::Disabled => TaskState::Enabled,
        };
        let machine: Machine = machine(approved.2.clone(), start.2, drifted_state);
        let recorded: Vec<ChangeRecord> = records(
            (approved.0, approved.1),
            (start.0, start.1),
            (previous_state, new_state),
        );
        let before: Vec<CurrentValue> = currents(&machine, &recorded);
        let undo: CarePlan = plan_undo(&recorded, &machine.deps(), NOW).expect("undo plan");

        prop_assert!(undo.items.is_empty());
        prop_assert_eq!(undo.limitations.len(), 3);
        prop_assert!(machine.startup.writes().is_empty());
        prop_assert!(machine.services.changes().is_empty());
        prop_assert!(machine.tasks.changes().is_empty());
        prop_assert_eq!(currents(&machine, &recorded), before);
    }

    /// D7: a valid approval value toggled through a plan and undone comes back byte for byte;
    /// the planned value decodes as the requested state.
    #[test]
    fn approval_values_round_trip_through_plan_and_undo(
        original in valid_approval(),
        disable in any::<bool>(),
        now in 1_u64..u64::MAX,
    ) {
        let start = ServiceStartConfig {
            start_type: ServiceStartType::Demand,
            delayed_auto_start: false,
        };
        let machine: Machine = machine(original.clone(), start, TaskState::Enabled);
        let listed: StartupInventory =
            inventory(&machine.deps(), &CancelToken::new()).expect("inventory");
        let toggle: Toggle = if disable { Toggle::Disable } else { Toggle::Enable };
        let id = StartupItemId(format!("run:user:native:{ENTRY}"));
        let plan: CarePlan = plan_toggle(&listed, std::slice::from_ref(&id), toggle, FileTime(now))
            .expect("plan");
        let was_disabled = matches!(
            listed.item(&id).map(|item| &item.state),
            Some(ItemState::Approval { approval: ApprovalState::Disabled { .. } })
        );
        let should_change = disable != was_disabled;

        prop_assert_eq!(plan.items.len(), usize::from(should_change));

        let records: Vec<ChangeRecord> = machine.apply(&plan, 1);
        let changed: StartupInventory =
            inventory(&machine.deps(), &CancelToken::new()).expect("inventory");
        let changed_state = changed.item(&id).map(|item| item.state.clone());
        let original_state: Option<ItemState> = listed.item(&id).map(|item| item.state.clone());
        let expected_state: Option<ItemState> = match (should_change, disable) {
            (false, _) => original_state,
            (true, true) => Some(ItemState::Approval {
                approval: ApprovalState::Disabled { disabled_at: Some(FileTime(now)) },
            }),
            (true, false) => Some(ItemState::Approval { approval: ApprovalState::Enabled }),
        };

        prop_assert_eq!(changed_state, expected_state);

        let undo: CarePlan = plan_undo(&records, &machine.deps(), FileTime(now)).expect("undo");

        machine.apply(&undo, 10);
        prop_assert_eq!(machine.startup.current(&user_slot(ENTRY)), original);
    }
}
