//! `candor software`: the read-only inventory, `software plan` (uninstall through the
//! program's own uninstaller or `msiexec /x`) and `software leftovers` (a Phase 2 cleanup
//! plan of Review items, never pre-selected, run with `candor clean run` into the
//! quarantine).

use candor_core::care::CarePlan;
use candor_core::cleaning::{CleanupPlan, PlanHash, PlanId, plan_hash};
use candor_core::quarantine::store_root;
use candor_core::report::plan_report;
use candor_core::software::{
    LeftoverDeps, LeftoverScan, ProgramId, SoftwareDeps, SoftwareInventory, SoftwareReport,
    find_leftovers, inventory, leftover_cleanup_plan, plan_uninstall,
};
use candor_os::FileTime;

use super::{SystemDeps, offer_save_and_print};
use crate::care::clean::save_plan;
use crate::care::{CareContext, Finish, emit};
use crate::error::CliError;
use crate::plan_text::render_plan;
use crate::system_args::{ListArgs, PlanOnlyArgs, SoftwarePlanArgs};
use crate::system_text::render_software;

/// Reads the software inventory (measuring install locations read-only).
fn read_inventory(
    deps: &SystemDeps<'_>,
    context: &CareContext<'_>,
) -> Result<SoftwareInventory, CliError> {
    let software_deps = SoftwareDeps {
        software: deps.software,
        volume: deps.volume,
        env: deps.folders,
        cancel: context.cancel,
    };
    let now: FileTime = (context.now)();
    let found: SoftwareInventory = inventory(&software_deps, now)?;

    Ok(found)
} // End of fn read_inventory.

/// `candor software`: every installed program with its reported and measured size, install
/// date and last use (approximate or Unknown).
///
/// # Errors
///
/// Cancellation, measuring and output errors; unreadable sources are limitations.
pub fn list(
    args: &ListArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: SoftwareInventory = read_inventory(&deps, context)?;
    let report: SoftwareReport = SoftwareReport::from_inventory(&found);
    let text: String = if args.json {
        serde_json::to_string_pretty(&report)?
    } else {
        render_software(&report, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn list.

/// `candor software plan`: plans uninstalling the listed programs, saves the plan and prints
/// it with its code. Nothing is started.
///
/// # Errors
///
/// An unknown program id, and file errors.
pub fn plan(
    args: &SoftwarePlanArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: SoftwareInventory = read_inventory(&deps, context)?;
    let ids: Vec<ProgramId> = args.ids.iter().cloned().map(ProgramId).collect();
    let now: FileTime = (context.now)();
    let care_plan: CarePlan = plan_uninstall(&found, &ids, now)?;

    offer_save_and_print(care_plan, args.json, context)
} // End of fn plan.

/// `candor software leftovers`: folders no installed program claims and no running program
/// uses, as a saved cleanup plan (Review, never pre-selected). Nothing is moved.
///
/// # Errors
///
/// Cancellation, measuring, plan and file errors.
pub fn leftovers(
    args: &PlanOnlyArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: SoftwareInventory = read_inventory(&deps, context)?;
    let leftover_deps = LeftoverDeps {
        volume: deps.volume,
        in_use: deps.in_use,
        processes: deps.processes,
        cancel: context.cancel,
    };
    let scan: LeftoverScan = find_leftovers(&leftover_deps, &found, deps.leftover_roots)?;
    let now: FileTime = (context.now)();
    let id = PlanId(format!("plan-{:016x}", now.0));
    let quarantine_root = deps.quarantine_volume.map(store_root);
    let cleanup: CleanupPlan = leftover_cleanup_plan(&scan, id, now, quarantine_root.as_deref());
    let hash: PlanHash = plan_hash(&cleanup)?;

    save_plan(context.data, &cleanup)?;

    let text: String = if args.json {
        plan_report::to_json(&cleanup)?
    } else {
        render_plan(&cleanup, &hash, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn leftovers.
