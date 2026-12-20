//! `candor startup`: the read-only inventory (with the boot-time history through the
//! elevated helper after `--allow-admin`), `startup plan` (disable or enable) and
//! `startup undo` (the reverse of applied changes, refused on drift).

use std::collections::BTreeSet;

use candor_core::care::{CarePlan, ChangeRecord, ChangeStatus, ValueReaders, reconcile_pending};
use candor_core::elevation::protocol::{
    ElevatedOutcome, ElevatedResponse, MAX_REQUESTED_BOOT_EVENTS, boot_events_request,
    decode_boot_events, decode_response, encode_request,
};
use candor_core::history::HistoryStore;
use candor_core::startup::{
    BootHistory, StartupDeps, StartupInventory, StartupItemId, StartupReport, Toggle, boot_history,
    compare_boot_times, inventory, plan_toggle, plan_undo,
};
use candor_os::cleaning::Elevation;
use candor_os::{BootEvent, FileTime};

use super::{SystemDeps, offer_save_and_print};
use crate::care::{CareContext, Finish, emit, existing_history};
use crate::error::CliError;
use crate::system_args::{ListArgs, StartupPlanArgs, StartupUndoArgs, ToggleChoice};
use crate::system_text::render_startup;
use crate::text::{line, render_value};

/// The startup view of `deps`.
fn startup_deps<'a>(deps: &SystemDeps<'a>) -> StartupDeps<'a> {
    StartupDeps {
        startup: deps.startup,
        services: deps.services,
        tasks: deps.tasks,
        signatures: deps.signatures,
        environment: deps.environment,
    }
} // End of fn startup_deps.

/// `candor startup`: lists every startup item with its publisher, state and risk.
///
/// # Errors
///
/// Cancellation, history and output errors; unreadable sources are limitations.
pub fn list(
    args: &ListArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: StartupInventory = inventory(&startup_deps(&deps), context.cancel)?;
    let mut report: StartupReport = StartupReport::new(&found);

    if args.boot_history {
        let history: Option<BootHistory> = read_boot_history(args.allow_admin, deps, context)?;

        if let Some(history) = history {
            report = with_boot_history(report, history, context)?;
        } // End of if let history.
    } // End of if boot_history.

    let text: String = if args.json {
        serde_json::to_string_pretty(&report)?
    } else {
        render_startup(&report, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn list.

/// Adds the boot history and, after an applied startup change, the comparison of the boots
/// before and after the latest one.
fn with_boot_history(
    report: StartupReport,
    history: BootHistory,
    context: &CareContext<'_>,
) -> Result<StartupReport, CliError> {
    let latest_change: Option<FileTime> = latest_applied_change(context)?;
    let Some(changed_at) = latest_change else {
        return Ok(report.with_boot_history(history));
    }; // End of let-else changed_at.
    let (before, after): (BootHistory, BootHistory) = history.split_at(changed_at);
    let comparison = compare_boot_times(&before, &after);

    Ok(report
        .with_boot_history(history)
        .with_boot_comparison(comparison))
} // End of fn with_boot_history.

/// When the newest applied startup change was recorded.
fn latest_applied_change(context: &CareContext<'_>) -> Result<Option<FileTime>, CliError> {
    let Some(store) = existing_history(context.data)? else {
        return Ok(None);
    }; // End of let-else store.
    let records: Vec<ChangeRecord> = store.list_changes()?;
    let latest: Option<FileTime> = records
        .iter()
        .filter(|record| record.status == ChangeStatus::Applied)
        .map(|record| record.recorded_at)
        .max();

    Ok(latest)
} // End of fn latest_applied_change.

/// Reads the boot-time history through the elevated helper: only with `--allow-admin`, and
/// only after printing why. A refusal or failure is a notice, not an error.
fn read_boot_history(
    allow_admin: bool,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Option<BootHistory>, CliError> {
    'done: {
        let Some(elevation) = deps.elevation.filter(|_| allow_admin) else {
            notice(context, "cli-startup-boot-needs-admin")?;
            break 'done Ok(None);
        }; // End of let-else elevation.

        notice(context, "cli-startup-boot-elevation-why")?;

        let events: Option<Vec<BootEvent>> = boot_events_from_helper(elevation, context)?;

        Ok(events.map(|events| boot_history(&events)))
    } // End of block 'done.
} // End of fn read_boot_history.

/// Asks the helper for the boot events; a protocol problem or refusal becomes a notice.
fn boot_events_from_helper(
    elevation: &dyn Elevation,
    context: &mut CareContext<'_>,
) -> Result<Option<Vec<BootEvent>>, CliError> {
    let request: Vec<u8> = match encode_request(&boot_events_request(MAX_REQUESTED_BOOT_EVENTS)) {
        Ok(request) => request,
        Err(error) => return notice_value(context, &error),
    }; // End of match encode_request.
    let reply: Vec<u8> = match elevation.run_elevated(&request, context.cancel) {
        Ok(reply) => reply,
        Err(error) => return notice_value(context, &error),
    }; // End of match run_elevated.
    let response: ElevatedResponse = match decode_response(&reply) {
        Ok(response) => response,
        Err(error) => return notice_value(context, &error),
    }; // End of match decode_response.

    match response.outcome {
        ElevatedOutcome::Done { stdout, .. } => match decode_boot_events(&stdout) {
            Ok(events) => Ok(Some(events)),
            Err(error) => notice_value(context, &error),
        },
        ElevatedOutcome::Refused { .. } | ElevatedOutcome::Failed { .. } => {
            notice(context, "cli-startup-boot-unavailable")?;
            Ok(None)
        }
    } // End of match outcome.
} // End of fn boot_events_from_helper.

/// Prints message `id` on standard error.
fn notice(context: &mut CareContext<'_>, id: &'static str) -> Result<(), CliError> {
    let text: String = line(context.localizer, id, &[]);

    emit(context.notices, &text)
} // End of fn notice.

/// Prints a value's message on standard error and gives no boot history.
fn notice_value(
    context: &mut CareContext<'_>,
    value: &dyn candor_os::ToMessage,
) -> Result<Option<Vec<BootEvent>>, CliError> {
    let text: String = render_value(context.localizer, value);

    emit(context.notices, &text)?;
    Ok(None)
} // End of fn notice_value.

/// `candor startup plan`: plans disabling or enabling the listed items, saves the plan and
/// prints it with its code. Nothing is written to the system.
///
/// # Errors
///
/// [`CliError::Core`] for an unknown or report-only item, and file errors.
pub fn plan(
    args: &StartupPlanArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let found: StartupInventory = inventory(&startup_deps(&deps), context.cancel)?;
    let ids: Vec<StartupItemId> = args.ids.iter().cloned().map(StartupItemId).collect();
    let toggle: Toggle = match args.toggle {
        ToggleChoice::Disable => Toggle::Disable,
        ToggleChoice::Enable => Toggle::Enable,
    }; // End of match toggle.
    let now: FileTime = (context.now)();
    let care_plan: CarePlan = plan_toggle(&found, &ids, toggle, now)?;

    offer_save_and_print(care_plan, args.json, context)
} // End of fn plan.

/// `candor startup undo`: plans reversing applied changes (all, or `--change` ids). Changes a
/// stopped run left pending are settled first from the values read now. A value that changed
/// since Candor wrote it is reported as drift and left alone; a named change that is not
/// applied is reported with its status.
///
/// # Errors
///
/// [`CliError::HistoryNotFound`] for an unknown change id, and history and file errors.
pub fn undo(
    args: &StartupUndoArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let now: FileTime = (context.now)();
    let readers = ValueReaders {
        startup: deps.startup,
        services: deps.services,
        tasks: deps.tasks,
    };
    let records: Vec<ChangeRecord> = match existing_history(context.data)? {
        Some(mut store) => {
            reconcile_pending(&mut store, &readers, now)?;
            selected_changes(&store, args.changes.as_deref())?
        }
        None => Vec::new(),
    }; // End of match existing_history.
    let care_plan: CarePlan = plan_undo(&records, &startup_deps(&deps), now)?;

    offer_save_and_print(care_plan, args.json, context)
} // End of fn undo.

/// The stored changes named by `ids` (whatever their status, so each one is answered), or
/// every applied change.
fn selected_changes(
    store: &HistoryStore,
    ids: Option<&[i64]>,
) -> Result<Vec<ChangeRecord>, CliError> {
    let records: Vec<ChangeRecord> = store.list_changes()?;
    let Some(ids) = ids else {
        let applied: Vec<ChangeRecord> = records
            .into_iter()
            .filter(|record| record.status == ChangeStatus::Applied)
            .collect();

        return Ok(applied);
    }; // End of let-else ids.
    let known: BTreeSet<i64> = records.iter().map(|record| record.id).collect();

    if let Some(missing) = ids.iter().find(|id| !known.contains(id)) {
        return Err(CliError::HistoryNotFound { id: *missing });
    } // End of if let missing.

    let wanted: BTreeSet<i64> = ids.iter().copied().collect();
    let selected: Vec<ChangeRecord> = records
        .into_iter()
        .filter(|record| wanted.contains(&record.id))
        .collect();

    Ok(selected)
} // End of fn selected_changes.
