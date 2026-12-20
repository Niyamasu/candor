//! `candor startup|software|disks run`: runs a saved care plan confirmed by its code.
//!
//! What runs is exactly what was confirmed: the saved plan is reloaded and
//! [`ConfirmedCarePlan::confirm`] refuses it unless its recomputed hash equals the code the
//! user typed. A plan that offers a restore point needs an explicit answer
//! (`--restore-point` or `--no-restore-point`). The executor records every change with its
//! exact previous value before making it, re-reads the value first (drift means no write),
//! and starts the elevated helper only after `--allow-admin`, for the items that need it.

use candor_core::audit::FileAuditSink;
use candor_core::care::{
    AdminConsent, CareDeps, CareOutcome, CarePlan, CarePlanKind, CareSummary, ConfirmedCarePlan,
    ElevationNeed, RestorePointChoice, RestorePointOffer, decide_offer, dry_run, execute,
};
use candor_core::cleaning::{ConfirmChannel, ItemId, PlanHash};
use candor_core::history::HistoryStore;
use candor_os::{FileTime, Message};

use super::{SystemDeps, last_restore_point_attempt, load_care_plan};
use crate::care::{CareContext, Finish, emit, open_history};
use crate::error::CliError;
use crate::system_args::{CareRunArgs, RestorePointAnswer, SystemArea};
use crate::system_text::{render_care_summary, render_messages};
use crate::text::{line, render};

/// Runs (or, with `--dry-run`, previews) a saved care plan.
///
/// # Errors
///
/// [`CliError::PlanNotFound`], [`CliError::PlanKindMismatch`], the hash mismatch,
/// [`CliError::RestorePointAnswerNeeded`], [`CliError::NothingSelected`], and history,
/// audit and output errors. Per-item OS failures are outcomes, not errors.
pub fn run(
    args: &CareRunArgs,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let plan: CarePlan = load_care_plan(context.data, &args.plan_id)?;

    check_area(&plan, args.area, &args.plan_id)?;

    let presented: PlanHash = args.confirm.trim().parse()?;
    let selected: Vec<ItemId> = selection(&plan, args.items.as_deref());
    let asked: RestorePointChoice = restore_point_choice(&plan, args.restore_point)?;
    let choice: RestorePointChoice = recheck_restore_point(&plan, asked, context)?;
    let confirmed: ConfirmedCarePlan = ConfirmedCarePlan::confirm(
        plan,
        &presented,
        &selected,
        ConfirmChannel::Cli,
        (context.now)(),
        choice,
    )?;
    let has_selection = confirmed.selected_items().next().is_some();

    if !has_selection {
        return Err(CliError::NothingSelected);
    } // End of if not has_selection.

    if args.dry_run {
        let lines: Vec<Message> = dry_run(confirmed.plan());
        let text: String = render_messages(&lines, context.localizer);

        emit(context.out, &text)?;
        return Ok(Finish::Done);
    } // End of if dry_run.

    execute_confirmed(args, &confirmed, deps, context)
} // End of fn run.

/// Refuses a plan of another area (a software plan given to `startup run`).
fn check_area(plan: &CarePlan, area: SystemArea, plan_id: &str) -> Result<(), CliError> {
    let is_match = match plan.kind {
        CarePlanKind::Startup | CarePlanKind::Undo => area == SystemArea::Startup,
        CarePlanKind::Software => area == SystemArea::Software,
        CarePlanKind::Maintenance => area == SystemArea::Disks,
    }; // End of match kind.

    if is_match {
        Ok(())
    } else {
        Err(CliError::PlanKindMismatch {
            id: plan_id.to_owned(),
        })
    } // End of if is_match.
} // End of fn check_area.

/// The `--item` ids, or the pre-selected items (only Safe items ever are).
fn selection(plan: &CarePlan, items: Option<&[u32]>) -> Vec<ItemId> {
    match items {
        Some(ids) => ids.iter().map(|id| ItemId(*id)).collect(),
        None => plan
            .items
            .iter()
            .filter(|item| item.preselected)
            .map(|item| item.id)
            .collect(),
    } // End of match items.
} // End of fn selection.

/// The restore-point choice: an offered restore point needs an explicit answer.
fn restore_point_choice(
    plan: &CarePlan,
    answer: RestorePointAnswer,
) -> Result<RestorePointChoice, CliError> {
    let is_offered = matches!(plan.restore_point, RestorePointOffer::Offered);

    match (is_offered, answer) {
        (true, RestorePointAnswer::NotGiven) => Err(CliError::RestorePointAnswerNeeded),
        (_, RestorePointAnswer::Create) => Ok(RestorePointChoice::Create),
        (_, RestorePointAnswer::Skip | RestorePointAnswer::NotGiven) => {
            Ok(RestorePointChoice::Skip)
        }
    } // End of match is_offered.
} // End of fn restore_point_choice.

/// Re-reads the last restore-point attempt right before the run: when one was attempted after
/// the plan was built (another plan ran first), [`RestorePointChoice::Create`] becomes
/// `Skip`, as for a plan built after that attempt, and the skip is reported. So at most one
/// attempt is made per 24 hours however many plans were built before either ran.
///
/// # Errors
///
/// History and output errors.
fn recheck_restore_point(
    plan: &CarePlan,
    asked: RestorePointChoice,
    context: &mut CareContext<'_>,
) -> Result<RestorePointChoice, CliError> {
    let wants_one = asked == RestorePointChoice::Create;

    'done: {
        if !wants_one {
            break 'done Ok(asked);
        } // End of if not wants_one.

        let now: FileTime = (context.now)();
        let last_attempt: Option<FileTime> = last_restore_point_attempt(context.data)?;
        let offer_now: RestorePointOffer = decide_offer(plan, last_attempt, now);
        let is_recent = matches!(offer_now, RestorePointOffer::SkippedRecent { .. });

        if !is_recent {
            break 'done Ok(asked);
        } // End of if not is_recent.

        let notice: String = render(
            context.localizer,
            &Message::new("care-restore-point-skipped-recent"),
        );

        emit(context.notices, &notice)?;
        Ok(RestorePointChoice::Skip)
    } // End of block 'done.
} // End of fn recheck_restore_point.

/// Runs the confirmed plan through the care executor and prints the summary.
fn execute_confirmed(
    args: &CareRunArgs,
    confirmed: &ConfirmedCarePlan,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let admin: AdminConsent = if args.allow_admin {
        print_elevation_reasons(confirmed, context)?;
        AdminConsent::Allowed
    } else {
        AdminConsent::NotAllowed
    }; // End of if allow_admin.
    let mut history: HistoryStore = open_history(context.data)?;
    let mut audit: FileAuditSink = FileAuditSink::open(&context.data.audit())?;
    let now_of = context.now;
    let clock = move || now_of();
    let mut care_deps = CareDeps {
        startup: deps.startup,
        services: deps.services,
        tasks: deps.tasks,
        software: deps.software,
        runner: deps.runner,
        elevation: deps.elevation,
        admin,
        history: &mut history,
        audit: &mut audit,
        free_space: deps.free_space,
        measure_roots: deps.measure_roots,
        clock: &clock,
    };
    let summary: CareSummary = execute(confirmed, &mut care_deps, context.cancel)?;
    let text: String = if args.json {
        serde_json::to_string_pretty(&summary)?
    } else {
        render_care_summary(&summary, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(finish_of(&summary))
} // End of fn execute_confirmed.

/// Before any elevation: which selected items may start the helper, and why (the restore
/// point included, when one was asked for).
fn print_elevation_reasons(
    confirmed: &ConfirmedCarePlan,
    context: &mut CareContext<'_>,
) -> Result<(), CliError> {
    let wants_restore_point = confirmed.restore_point() == RestorePointChoice::Create;

    for item in confirmed.selected_items() {
        let Some(reason_id) = elevation_reason_id(item.elevation) else {
            continue;
        }; // End of let-else reason_id.
        let text: String = line(
            context.localizer,
            reason_id,
            &[
                ("item", item.id.0.to_string()),
                ("title", item.title.clone()),
            ],
        );

        emit(context.notices, &text)?;
    } // End of for item.

    if wants_restore_point {
        let text: String = line(context.localizer, "cli-system-elevation-restore-point", &[]);

        emit(context.notices, &text)?;
    } // End of if wants_restore_point.

    Ok(())
} // End of fn print_elevation_reasons.

/// The reason line of an item that may start the helper: "needs" for items that always do,
/// "may need" for items that do only when Windows denies the direct change.
fn elevation_reason_id(need: ElevationNeed) -> Option<&'static str> {
    match need {
        ElevationNeed::None => None,
        ElevationNeed::Always => Some("cli-system-elevation-reason"),
        ElevationNeed::OnAccessDenied => Some("cli-system-elevation-reason-maybe"),
    } // End of match need.
} // End of fn elevation_reason_id.

/// How the run ended.
fn finish_of(summary: &CareSummary) -> Finish {
    let has_problem = summary
        .items
        .iter()
        .any(|result| is_problem(result.outcome));

    if summary.cancelled {
        Finish::Cancelled
    } else if has_problem {
        Finish::Problems
    } else {
        Finish::Done
    } // End of if cancelled.
} // End of fn finish_of.

/// Whether `outcome` is anything but done.
fn is_problem(outcome: CareOutcome) -> bool {
    !matches!(
        outcome,
        CareOutcome::Applied | CareOutcome::Completed { .. }
    )
} // End of fn is_problem.
