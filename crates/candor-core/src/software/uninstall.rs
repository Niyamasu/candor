//! The uninstall care plan (PLAN.md E.1 "Uninstall"): one Review item per selected program
//! whose own uninstaller Candor can start, never pre-selected, with the reported and measured
//! sizes. The reason never cites last use: an uninstall is only ever the user's choice.

use candor_os::{FileTime, Limitation, LimitationSeverity, Message};
use candor_rules::RiskLevel;

use super::SoftwareError;
use super::model::{InstalledProgram, ProgramId, SoftwareInventory, UninstallRoute};
use crate::care::{
    CARE_PLAN_SCHEMA_VERSION, CareAction, CareItem, CarePlan, CarePlanKind, ElevationNeed,
    RestorePointOffer,
};
use crate::cleaning::{ItemId, PlanId};

/// Builds the care plan that uninstalls `selected` (in the order given, duplicates once).
///
/// AppX packages and programs whose uninstaller Candor cannot start are not items: each adds
/// a limitation naming the program and the route (Settings > Apps, or why not).
///
/// # Errors
///
/// [`SoftwareError::UnknownProgram`] for an id not in `inventory`, and
/// [`SoftwareError::Care`] when the plan fails its own validation (a bug).
pub fn plan_uninstall(
    inventory: &SoftwareInventory,
    selected: &[ProgramId],
    now: FileTime,
) -> Result<CarePlan, SoftwareError> {
    let mut items: Vec<CareItem> = Vec::with_capacity(selected.len());
    let mut limitations: Vec<Limitation> = Vec::new();
    let mut seen: Vec<&ProgramId> = Vec::with_capacity(selected.len());

    for id in selected {
        let is_repeat = seen.contains(&id);

        if is_repeat {
            continue;
        } // End of if is_repeat.

        seen.push(id);

        let program: &InstalledProgram = inventory
            .program(id)
            .ok_or_else(|| SoftwareError::UnknownProgram(id.clone()))?;

        match &program.uninstall {
            UninstallRoute::Command { command } => {
                let item_id = ItemId(u32::try_from(items.len()).unwrap_or(u32::MAX));

                items.push(uninstall_item(item_id, program, command.clone()));
            }
            UninstallRoute::OpenSettingsApps | UninstallRoute::Unavailable { .. } => {
                limitations.push(not_uninstallable(program));
            }
        } // End of match uninstall.
    } // End of for id.

    let plan = CarePlan {
        schema_version: CARE_PLAN_SCHEMA_VERSION,
        id: PlanId(format!("software-uninstall-{}", now.0)),
        kind: CarePlanKind::Software,
        created_at: now,
        items,
        restore_point: RestorePointOffer::NotNeeded,
        limitations,
    };

    plan.validate()?;
    Ok(plan)
} // End of fn plan_uninstall.

/// One Review uninstall item.
fn uninstall_item(
    id: ItemId,
    program: &InstalledProgram,
    command: candor_os::UninstallCommand,
) -> CareItem {
    let name: String = program.name.to_string_lossy();
    let reason: Message = Message::new("software-uninstall-reason").with_arg("name", name.clone());

    CareItem {
        id,
        title: name,
        reason,
        risk: RiskLevel::Review,
        preselected: false,
        action: CareAction::Uninstall { command },
        // The uninstaller raises its own prompt when it needs one; Candor never elevates it.
        elevation: ElevationNeed::None,
        reported_bytes: program.reported_size.bytes(),
        measured_bytes: program.measured_size.allocated_bytes(),
    }
} // End of fn uninstall_item.

/// The limitation for a selected program Candor does not uninstall itself.
fn not_uninstallable(program: &InstalledProgram) -> Limitation {
    let name: String = program.name.to_string_lossy();
    let what: Message = Message::new("software-uninstall-not-started").with_arg("name", name);
    let why: Message = match &program.uninstall {
        UninstallRoute::OpenSettingsApps => Message::new("software-uninstall-use-settings"),
        UninstallRoute::Unavailable { reason } => {
            Message::new("software-uninstall-blocked").with_arg("reason", block_key(*reason))
        }
        UninstallRoute::Command { .. } => {
            Message::new("software-uninstall-blocked").with_arg("reason", "no-command".to_owned())
        }
    }; // End of match uninstall.

    Limitation::new(what, why, LimitationSeverity::Info)
} // End of fn not_uninstallable.

/// The Fluent selector key of a block reason.
pub(crate) fn block_key(reason: super::model::UninstallBlock) -> String {
    let key: &'static str = match reason {
        super::model::UninstallBlock::NoCommand => "no-command",
        super::model::UninstallBlock::Unparsed => "unparsed",
        super::model::UninstallBlock::NotAbsolute => "not-absolute",
        super::model::UninstallBlock::ScriptHost => "script-host",
    }; // End of match reason.

    key.to_owned()
} // End of fn block_key.
