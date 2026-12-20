//! Care plans for startup items: [`plan_toggle`] (disable or re-enable selected items) and
//! [`plan_undo`] (put back what recorded changes wrote, unless the value drifted). Both are
//! dry runs: they read, list every change with its exact previous and new value, and write
//! nothing. The care executor applies a confirmed plan.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use candor_fs_parsers::startup_approved::{encode_disabled, encode_enabled};
use candor_os::{
    ApprovedSlot, FileTime, Limitation, LimitationSeverity, Message, OsError, ServiceStartConfig,
    ServiceStartType, StartupScope, TaskPath, TaskState, ToMessage,
};
use candor_rules::RiskLevel;
use serde::{Deserialize, Serialize};

use super::ids;
use super::inventory::{StartupDeps, decode_approval, is_driver_start};
use super::model::{ApprovalState, ItemControl, StartupInventory, StartupItem, StartupItemId};
use super::risk::RiskSubject;
use crate::care::{
    CARE_PLAN_SCHEMA_VERSION, CareAction, CareError, CareItem, CarePlan, CarePlanKind,
    ChangeRecord, ChangeStatus, CurrentValue, ElevationNeed, RestorePointOffer, decide_offer,
};
use crate::cleaning::{ItemId, PlanId};

/// What [`plan_toggle`] does to the selected items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Toggle {
    /// Stop them from starting (approval value disabled, service Disabled, task disabled).
    Disable,
    /// Let them start again (approval value enabled, service Manual, task enabled).
    Enable,
} // End of enum Toggle.

/// Plans disabling or enabling the items `selected` of `inventory`.
///
/// A `StartupApproved` item keeps its exact current bytes as `previous` and gets
/// `encode_disabled(now)` or `encode_enabled()` as `new`; a service gets `Disabled` or `Demand`
/// (always elevated); a task gets its new state (elevated only on access denied, for
/// `\Microsoft\` tasks). Every item is Review or Advanced and none is pre-selected. Items
/// Candor never changes (machine scope, unknown approval format, RunOnce, drivers, browser
/// extensions), items already in the requested state and ids not in the inventory are left
/// out with a [`Limitation`] each. The restore-point offer comes from
/// [`decide_offer`] with no earlier attempt; the caller re-decides it with the last attempt
/// from history before hashing.
///
/// # Errors
///
/// [`CareError`] from [`CarePlan::validate`] (never expected: ids are unique and nothing is
/// pre-selected).
pub fn plan_toggle(
    inventory: &StartupInventory,
    selected: &[StartupItemId],
    toggle: Toggle,
    now: FileTime,
) -> Result<CarePlan, CareError> {
    let by_id: BTreeMap<&StartupItemId, &StartupItem> = inventory
        .items
        .iter()
        .map(|item| (&item.id, item))
        .collect();
    let mut builder = PlanBuilder::new(now);
    let mut seen: BTreeSet<&StartupItemId> = BTreeSet::new();

    for id in selected {
        let is_repeat = !seen.insert(id);

        if is_repeat {
            continue;
        } // End of if is_repeat.

        match by_id.get(id) {
            Some(item) => builder.add_toggle(item, toggle),
            None => builder.skip(unknown_item(id)),
        } // End of match by_id.get.
    } // End of for id.

    builder.finish(PlanId(format!("startup-{}", now.0)), CarePlanKind::Startup)
} // End of fn plan_toggle.

/// Plans undoing the `Applied` changes among `records`, reading each current value through
/// `deps`. Only the newest change of each setting is undone; a change whose current value is
/// no longer what Candor wrote has drifted and is left out (never overwritten), as are
/// irreversible changes, machine-scope values and values that cannot be read, each with a
/// [`Limitation`]. A record that is not `Applied` (pending, failed, drifted or already
/// undone) is left out with a limitation naming its status, so callers pass only the records
/// the user named, or only applied ones. Run [`crate::care::reconcile_pending`] first so a
/// change a stopped run left `Pending` can be undone.
///
/// # Errors
///
/// [`CareError`] from [`CarePlan::validate`] (never expected).
pub fn plan_undo(
    records: &[ChangeRecord],
    deps: &StartupDeps<'_>,
    now: FileTime,
) -> Result<CarePlan, CareError> {
    let (mut newest_first, not_applied): (Vec<&ChangeRecord>, Vec<&ChangeRecord>) = records
        .iter()
        .partition(|record| record.status == ChangeStatus::Applied);
    let mut builder = PlanBuilder::new(now);

    for record in not_applied {
        builder.skip(not_applied_skip(record));
    } // End of for record.
    let mut undone_targets: BTreeSet<TargetKey> = BTreeSet::new();

    newest_first.sort_by_key(|record| Reverse(record.id));

    for record in newest_first {
        let Some(reverse) = record.action.reverse() else {
            builder.skip(undo_skip(
                ids::UNDO_NOT_REVERSIBLE,
                ids::UNDO_NOT_REVERSIBLE_WHY,
                record,
            ));
            continue;
        }; // End of let-else reverse.
        let Some(target) = TargetKey::of(&record.action) else {
            continue;
        }; // End of let-else target.
        let is_superseded = !undone_targets.insert(target);

        if is_superseded {
            builder.skip(undo_skip(
                ids::UNDO_SUPERSEDED,
                ids::UNDO_SUPERSEDED_WHY,
                record,
            ));
            continue;
        } // End of if is_superseded.

        builder.add_undo(record, reverse, deps);
    } // End of for record.

    builder.finish(
        PlanId(format!("startup-undo-{}", now.0)),
        CarePlanKind::Undo,
    )
} // End of fn plan_undo.

/// The setting a reversible action changes (service names compared case-insensitively).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum TargetKey {
    /// A `StartupApproved` value.
    Approved(ApprovedSlot),
    /// A service, by ASCII-lowercased name.
    Service(Vec<u16>),
    /// A task.
    Task(TaskPath),
} // End of enum TargetKey.

impl TargetKey {
    /// The key of `action`, for reversible actions.
    fn of(action: &CareAction) -> Option<Self> {
        match action {
            CareAction::StartupApproved { slot, .. } => Some(Self::Approved(slot.clone())),
            CareAction::ServiceStart { service, .. } => {
                let lowered: Vec<u16> = service
                    .units()
                    .iter()
                    .map(|unit| ascii_lower(*unit))
                    .collect();

                Some(Self::Service(lowered))
            }
            CareAction::TaskState { task, .. } => Some(Self::Task(task.clone())),
            CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => None,
        } // End of match action.
    } // End of fn of.
} // End of impl TargetKey.

/// `unit` lowercased when it is an ASCII capital letter.
fn ascii_lower(unit: u16) -> u16 {
    let is_capital = (0x41..=0x5A).contains(&unit);

    if is_capital { unit + 0x20 } else { unit }
} // End of fn ascii_lower.

/// Builds a care plan item by item.
struct PlanBuilder {
    now: FileTime,
    items: Vec<CareItem>,
    limitations: Vec<Limitation>,
} // End of struct PlanBuilder.

/// The parts of one planned change.
struct Change {
    title: String,
    reason: &'static str,
    risk: RiskLevel,
    action: CareAction,
    elevation: ElevationNeed,
} // End of struct Change.

impl PlanBuilder {
    /// An empty builder.
    fn new(now: FileTime) -> Self {
        Self {
            now,
            items: Vec::new(),
            limitations: Vec::new(),
        }
    } // End of fn new.

    /// Records why something was left out.
    fn skip(&mut self, limitation: Limitation) {
        self.limitations.push(limitation);
    } // End of fn skip.

    /// Adds one change as the next item (never pre-selected).
    fn push(&mut self, change: Change) {
        let next: u32 = u32::try_from(self.items.len()).unwrap_or(u32::MAX);
        let reason = Message::new(change.reason).with_arg("name", change.title.as_str());

        self.items.push(CareItem {
            id: ItemId(next),
            title: change.title,
            reason,
            risk: change.risk,
            preselected: false,
            action: change.action,
            elevation: change.elevation,
            reported_bytes: None,
            measured_bytes: None,
        });
    } // End of fn push.

    /// Plans toggling one inventory item, or records why it is left out.
    fn add_toggle(&mut self, item: &StartupItem, toggle: Toggle) {
        let planned: Result<(CareAction, ElevationNeed), Refusal<'_>> =
            toggle_action(item, toggle, self.now);

        match planned {
            Ok((action, elevation)) => self.push(Change {
                title: item.display_name.clone(),
                reason: toggle_reason(toggle),
                risk: item.risk,
                action,
                elevation,
            }),
            Err(refusal) => self.skip(refusal.to_limitation(item)),
        } // End of match planned.
    } // End of fn add_toggle.

    /// Plans undoing one record after the drift check, or records why it is left out.
    fn add_undo(&mut self, record: &ChangeRecord, reverse: CareAction, deps: &StartupDeps<'_>) {
        let is_machine_value = matches!(
            &record.action,
            CareAction::StartupApproved { slot, .. } if is_machine(slot)
        );

        if is_machine_value {
            self.skip(undo_skip(
                ids::UNDO_MACHINE_SCOPE,
                ids::REPORT_ONLY_MACHINE_SCOPE,
                record,
            ));
            return;
        } // End of if is_machine_value.

        let current: CurrentValue = match read_current(&record.action, deps) {
            Ok(Some(current)) => current,
            Ok(None) => return,
            Err(error) => {
                self.skip(read_failed(record, &error));
                return;
            }
        }; // End of match read_current.
        let has_drifted = !record.action.wrote(&current);

        if has_drifted {
            self.skip(undo_skip(ids::UNDO_DRIFTED, ids::UNDO_DRIFTED_WHY, record));
            return;
        } // End of if has_drifted.

        let (risk, elevation) = undo_risk(&reverse);

        self.push(Change {
            title: record.title.clone(),
            reason: ids::REASON_UNDO,
            risk,
            action: reverse,
            elevation,
        });
    } // End of fn add_undo.

    /// The validated plan.
    fn finish(self, id: PlanId, kind: CarePlanKind) -> Result<CarePlan, CareError> {
        let mut plan = CarePlan {
            schema_version: CARE_PLAN_SCHEMA_VERSION,
            id,
            kind,
            created_at: self.now,
            items: self.items,
            restore_point: RestorePointOffer::NotNeeded,
            limitations: self.limitations,
        };

        plan.restore_point = decide_offer(&plan, None, self.now);
        plan.validate()?;
        Ok(plan)
    } // End of fn finish.
} // End of impl PlanBuilder.

/// True for an HKLM slot (never written by Candor).
fn is_machine(slot: &ApprovedSlot) -> bool {
    slot.scope == StartupScope::Machine
} // End of fn is_machine.

/// The reason message of a toggle.
fn toggle_reason(toggle: Toggle) -> &'static str {
    match toggle {
        Toggle::Disable => ids::REASON_DISABLE,
        Toggle::Enable => ids::REASON_ENABLE,
    } // End of match toggle.
} // End of fn toggle_reason.

/// Why an item is left out of a toggle plan.
#[derive(Debug, Clone, Copy)]
enum Refusal<'a> {
    /// The item is reported only (its control says why and where to change it).
    Control {
        /// Why.
        why: &'a Message,
        /// Where the user can change it.
        how: Option<&'a Message>,
    },
    /// Candor never writes this value (fixed message ids).
    Fixed {
        /// Why.
        why: &'static str,
        /// Where the user can change it.
        how: Option<&'static str>,
    },
    /// The item already has the requested state.
    Already,
} // End of enum Refusal.

impl Refusal<'_> {
    /// The limitation reporting this refusal for `item`.
    fn to_limitation(self, item: &StartupItem) -> Limitation {
        match self {
            Self::Control { why, how } => report_only(item, why, how),
            Self::Fixed { why, how } => {
                let why_message = Message::new(why);
                let how_message: Option<Message> = how.map(Message::new);

                report_only(item, &why_message, how_message.as_ref())
            }
            Self::Already => already(item),
        } // End of match self.
    } // End of fn to_limitation.
} // End of impl Refusal.

/// The action and elevation that toggle `item`, or why it cannot be toggled.
fn toggle_action(
    item: &StartupItem,
    toggle: Toggle,
    now: FileTime,
) -> Result<(CareAction, ElevationNeed), Refusal<'_>> {
    match &item.control {
        ItemControl::StartupApproved { slot, current } => {
            approved_action(slot, current.as_deref(), toggle, now)
        }
        ItemControl::Service { name, current } => {
            let new: ServiceStartConfig = service_target(*current, toggle)?;
            let action = CareAction::ServiceStart {
                service: name.clone(),
                previous: *current,
                new,
            };

            Ok((action, ElevationNeed::Always))
        }
        ItemControl::Task { path, current } => {
            let new: TaskState = task_target(*current, toggle)?;
            let action = CareAction::TaskState {
                task: path.clone(),
                previous: *current,
                new,
            };

            Ok((action, task_elevation(path)))
        }
        ItemControl::ReportOnly { why, how } => Err(Refusal::Control {
            why,
            how: how.as_ref(),
        }),
    } // End of match item.control.
} // End of fn toggle_action.

/// A `StartupApproved` write: refused for machine scope and an unknown format; exact
/// current bytes as `previous`.
fn approved_action(
    slot: &ApprovedSlot,
    current: Option<&[u8]>,
    toggle: Toggle,
    now: FileTime,
) -> Result<(CareAction, ElevationNeed), Refusal<'static>> {
    let state: ApprovalState = decode_approval(current);
    let is_refused = is_machine(slot) || state == ApprovalState::Unknown;

    if is_refused {
        return Err(Refusal::Fixed {
            why: refusal_reason(slot),
            how: Some(ids::HOW_SETTINGS_STARTUP_APPS),
        });
    } // End of if is_refused.

    let is_disabled = matches!(state, ApprovalState::Disabled { .. });
    let is_already = match toggle {
        Toggle::Disable => is_disabled,
        Toggle::Enable => !is_disabled,
    }; // End of match toggle.

    if is_already {
        return Err(Refusal::Already);
    } // End of if is_already.

    let new_bytes: Vec<u8> = match toggle {
        Toggle::Disable => encode_disabled(now.0).to_vec(),
        Toggle::Enable => encode_enabled().to_vec(),
    }; // End of match toggle.
    let action = CareAction::StartupApproved {
        slot: slot.clone(),
        previous: current.map(<[u8]>::to_vec),
        new: Some(new_bytes),
    };

    Ok((action, ElevationNeed::None))
} // End of fn approved_action.

/// Why a `StartupApproved` value is not written.
fn refusal_reason(slot: &ApprovedSlot) -> &'static str {
    if is_machine(slot) {
        ids::REPORT_ONLY_MACHINE_SCOPE
    } else {
        ids::REPORT_ONLY_UNKNOWN_STATE
    } // End of if is_machine.
} // End of fn refusal_reason.

/// The new start configuration: `Disabled` or `Demand`, the delayed flag unchanged. Drivers
/// (boot, system) are refused.
fn service_target(
    current: ServiceStartConfig,
    toggle: Toggle,
) -> Result<ServiceStartConfig, Refusal<'static>> {
    let is_driver = is_driver_start(current.start_type);

    if is_driver {
        return Err(Refusal::Fixed {
            why: ids::REPORT_ONLY_DRIVER,
            how: None,
        });
    } // End of if is_driver.

    let is_disabled = current.start_type == ServiceStartType::Disabled;
    let (is_already, start_type) = match toggle {
        Toggle::Disable => (is_disabled, ServiceStartType::Disabled),
        Toggle::Enable => (!is_disabled, ServiceStartType::Demand),
    }; // End of match toggle.

    if is_already {
        return Err(Refusal::Already);
    } // End of if is_already.

    Ok(ServiceStartConfig {
        start_type,
        delayed_auto_start: current.delayed_auto_start,
    })
} // End of fn service_target.

/// The new task state, unless the task already has it.
fn task_target(current: TaskState, toggle: Toggle) -> Result<TaskState, Refusal<'static>> {
    let wanted: TaskState = match toggle {
        Toggle::Disable => TaskState::Disabled,
        Toggle::Enable => TaskState::Enabled,
    }; // End of match toggle.
    let is_already = current == wanted;

    if is_already {
        return Err(Refusal::Already);
    } // End of if is_already.

    Ok(wanted)
} // End of fn task_target.

/// `\Microsoft\` tasks need the elevated helper when Windows refuses the direct call.
fn task_elevation(path: &TaskPath) -> ElevationNeed {
    let is_microsoft = path.is_microsoft();

    if is_microsoft {
        ElevationNeed::OnAccessDenied
    } else {
        ElevationNeed::None
    } // End of if is_microsoft.
} // End of fn task_elevation.

/// The risk and elevation of an undo action (the same as the change it reverses).
fn undo_risk(action: &CareAction) -> (RiskLevel, ElevationNeed) {
    match action {
        CareAction::StartupApproved { .. } => (RiskSubject::UserEntry.risk(), ElevationNeed::None),
        CareAction::ServiceStart { .. } => (RiskSubject::Service.risk(), ElevationNeed::Always),
        CareAction::TaskState { task, .. } => {
            (RiskSubject::of_task(task).risk(), task_elevation(task))
        }
        CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => {
            (RiskLevel::Advanced, ElevationNeed::Always)
        }
    } // End of match action.
} // End of fn undo_risk.

/// The current value of the setting `action` changed; `None` for irreversible actions.
fn read_current(
    action: &CareAction,
    deps: &StartupDeps<'_>,
) -> Result<Option<CurrentValue>, OsError> {
    let current: Option<CurrentValue> = match action {
        CareAction::StartupApproved { slot, .. } => {
            Some(CurrentValue::Approved(deps.startup.read_approved(slot)?))
        }
        CareAction::ServiceStart { service, .. } => {
            Some(CurrentValue::Service(deps.services.start_config(service)?))
        }
        CareAction::TaskState { task, .. } => Some(CurrentValue::Task(deps.tasks.state(task)?)),
        CareAction::Uninstall { .. } | CareAction::OsMechanism { .. } => None,
    }; // End of match action.

    Ok(current)
} // End of fn read_current.

/// "`name` is reported only": why, and where to change it.
fn report_only(item: &StartupItem, why: &Message, how: Option<&Message>) -> Limitation {
    let what = Message::new(ids::PLAN_REPORT_ONLY).with_arg("name", item.display_name.as_str());
    let limitation = Limitation::new(what, why.clone(), LimitationSeverity::Info);

    match how {
        Some(how) => limitation.with_how_to_enable(how.clone()),
        None => limitation,
    } // End of match how.
} // End of fn report_only.

/// "`name` is already in the requested state".
fn already(item: &StartupItem) -> Limitation {
    let what = Message::new(ids::PLAN_ALREADY).with_arg("name", item.display_name.as_str());

    Limitation::new(
        what,
        Message::new(ids::PLAN_ALREADY_WHY),
        LimitationSeverity::Info,
    )
} // End of fn already.

/// "`id` is not in the inventory".
fn unknown_item(id: &StartupItemId) -> Limitation {
    let what = Message::new(ids::PLAN_UNKNOWN_ITEM).with_arg("item", id.0.as_str());

    Limitation::new(
        what,
        Message::new(ids::PLAN_UNKNOWN_ITEM_WHY),
        LimitationSeverity::Partial,
    )
} // End of fn unknown_item.

/// An undo left out for `why`.
fn undo_skip(what: &'static str, why: &'static str, record: &ChangeRecord) -> Limitation {
    let message = Message::new(what).with_arg("name", record.title.as_str());

    Limitation::new(message, Message::new(why), LimitationSeverity::Partial)
} // End of fn undo_skip.

/// An undo left out because the change is not applied; the status is a Fluent selector.
fn not_applied_skip(record: &ChangeRecord) -> Limitation {
    let status: &'static str = match record.status {
        ChangeStatus::Pending => "pending",
        ChangeStatus::Applied => "applied",
        ChangeStatus::Failed { .. } => "failed",
        ChangeStatus::Drifted => "drifted",
        ChangeStatus::Undone => "undone",
    }; // End of match status.
    let what = Message::new(ids::UNDO_NOT_APPLIED)
        .with_arg("name", record.title.as_str())
        .with_arg("id", record.id)
        .with_arg("status", status);

    Limitation::new(
        what,
        Message::new(ids::UNDO_NOT_APPLIED_WHY),
        LimitationSeverity::Partial,
    )
} // End of fn not_applied_skip.

/// An undo left out because the current value could not be read.
fn read_failed(record: &ChangeRecord, error: &OsError) -> Limitation {
    let what = Message::new(ids::UNDO_READ_FAILED).with_arg("name", record.title.as_str());

    Limitation::new(what, error.to_message(), LimitationSeverity::Partial)
} // End of fn read_failed.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::startup::model::{ItemState, Publisher, StartupItemKind};
    use candor_os::{ApprovedKind, WideText};

    const NOW: FileTime = FileTime(133_800_000_000_000_000);

    /// A user Run item whose control holds `slot_scope` and `current` (a stale inventory may
    /// hold bytes or a scope the plan must still refuse).
    fn approved_item(slot_scope: StartupScope, current: Option<Vec<u8>>) -> StartupItem {
        let name = WideText::from_str_units("Sync");

        StartupItem {
            id: StartupItemId("run:user:native:Sync".to_owned()),
            kind: StartupItemKind::Run,
            scope: StartupScope::User,
            name: name.clone(),
            display_name: "Sync".to_owned(),
            command: None,
            target: None,
            publisher: Publisher::NotSigned,
            state: ItemState::NoApprovalValue,
            risk: RiskLevel::Review,
            control: ItemControl::StartupApproved {
                slot: ApprovedSlot {
                    scope: slot_scope,
                    kind: ApprovedKind::Run,
                    value_name: name,
                },
                current,
            },
            notes: Vec::new(),
        }
    } // End of fn approved_item.

    fn plan_for(item: StartupItem, toggle: Toggle) -> CarePlan {
        let id: StartupItemId = item.id.clone();
        let inventory = StartupInventory {
            items: vec![item],
            limitations: Vec::new(),
        };

        plan_toggle(&inventory, &[id], toggle, NOW).unwrap()
    } // End of fn plan_for.

    #[test]
    fn unknown_bytes_are_refused_even_when_the_control_allows_a_write() {
        let unknown: Vec<u8> = vec![9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let plan: CarePlan = plan_for(
            approved_item(StartupScope::User, Some(unknown)),
            Toggle::Disable,
        );

        assert!(plan.items.is_empty());
        assert_eq!(
            plan.limitations
                .first()
                .map(|limitation| limitation.why().id()),
            Some(ids::REPORT_ONLY_UNKNOWN_STATE)
        );
    } // End of fn unknown_bytes_are_refused_even_when_the_control_allows_a_write.

    #[test]
    fn machine_slots_are_refused_even_when_the_control_allows_a_write() {
        let plan: CarePlan = plan_for(approved_item(StartupScope::Machine, None), Toggle::Disable);

        assert!(plan.items.is_empty());
        assert_eq!(
            plan.limitations
                .first()
                .map(|limitation| limitation.why().id()),
            Some(ids::REPORT_ONLY_MACHINE_SCOPE)
        );
    } // End of fn machine_slots_are_refused_even_when_the_control_allows_a_write.

    #[test]
    fn disabling_keeps_the_exact_previous_bytes_and_writes_the_time() {
        let previous: Vec<u8> = vec![6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let plan: CarePlan = plan_for(
            approved_item(StartupScope::User, Some(previous.clone())),
            Toggle::Disable,
        );
        let mut expected_new: Vec<u8> = vec![3, 0, 0, 0];

        expected_new.extend_from_slice(&NOW.0.to_le_bytes());

        let item: &CareItem = plan.items.first().unwrap();

        assert!(!item.preselected);
        assert_eq!(item.risk, RiskLevel::Review);
        assert_eq!(item.elevation, ElevationNeed::None);
        assert!(matches!(
            &item.action,
            CareAction::StartupApproved { previous: Some(old), new: Some(new), .. }
                if *old == previous && *new == expected_new
        ));
    } // End of fn disabling_keeps_the_exact_previous_bytes_and_writes_the_time.

    #[test]
    fn an_absent_value_is_enabled_and_its_undo_deletes_it() {
        let enable: CarePlan = plan_for(approved_item(StartupScope::User, None), Toggle::Enable);
        let disable: CarePlan = plan_for(approved_item(StartupScope::User, None), Toggle::Disable);
        let action: Option<&CareAction> = disable.items.first().map(|item| &item.action);
        let reverse: Option<CareAction> = action.and_then(CareAction::reverse);

        assert!(enable.items.is_empty());
        assert!(matches!(
            reverse,
            Some(CareAction::StartupApproved { new: None, .. })
        ));
    } // End of fn an_absent_value_is_enabled_and_its_undo_deletes_it.
} // End of mod tests.
