//! `candor clean plan` (the dry run, saved by id) and `candor clean run` (a saved plan
//! confirmed by its hash).
//!
//! What runs is exactly what was confirmed: `run` reloads the saved plan, and
//! [`ConfirmedPlan::confirm`] refuses it unless its recomputed hash equals the code the user
//! typed. The exclusion list is reloaded right before the run, so an exclusion added after
//! planning still skips its item (the executor re-checks every item).
//!
//! `clean --scheduled --plan-only` (the scheduled-cleaning task) is `plan` limited to the
//! listed rules, each of which must be Safe: it prepares a plan and never runs one, so a
//! scheduled run is never a standing confirmation.

use std::io::Write;
use std::path::{Path, PathBuf};

use candor_core::audit::FileAuditSink;
use candor_core::cleaning::{
    CleanupPlan, ConfirmChannel, ConfirmedPlan, ExclusionList, ExclusionQuery, ItemId,
    PLAN_SCHEMA_VERSION, PlanHash, PlanId, PlanInputs, PlanItem, ProtectedPaths, RuleRef,
    build_plan, held_until_purge, plan_hash,
};
use candor_core::execute::{
    ActionOutcome, ActionResult, ElevationNotice, ElevationRecord, ExecutionSummary, Executor,
    ExecutorDeps,
};
use candor_core::history::{HistoryKind, HistoryRecord};
use candor_core::logging::{DecisionEvent, log_decision};
use candor_core::privacy::recheck_before_execution;
use candor_core::quarantine::{QuarantineIo, store_root};
use candor_core::report::html_report::{execution_to_html, plan_to_html};
use candor_core::report::{execution_report, plan_report};
use candor_core::schedule::{ScheduleError, is_argument_safe_rule_id};
use candor_os::{FileTime, Message};
use candor_rules::{RiskLevel, RuleSet, RuleSetSource, SUPPORTED_SCHEMA, load_rule_set};

use super::volume_stores::VolumeStores;
use super::{
    BUILT_IN_RULES, CareContext, CareSystem, Finish, emit, load_exclusions, open_history,
    protected_paths, quarantine_io, read_optional, write_file,
};
use crate::care_args::{CleanPlanArgs, CleanRunArgs, ReportFormat};
use crate::data_dir::DataDir;
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::plan_text::{PreviewLine, render_plan, render_preview, render_run, risk_id};
use crate::text::{line, render};

/// `candor clean plan`: builds the plan, saves it, prints it with its plan code. Nothing on
/// disk is changed except the saved plan in the data folder.
///
/// # Errors
///
/// Rule, exclusion, plan and file errors.
pub fn plan(
    args: &CleanPlanArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    if args.scheduled {
        check_scheduled_rule_ids(&args.rule_ids)?;
    } // End of if scheduled.

    let rules: RuleSet = load_rules(args.rules_file.as_deref(), &args.rule_ids)?;

    if args.scheduled {
        check_scheduled_rules_safe(&rules)?;
    } // End of if scheduled.

    let (plan, hash) = build_saved_plan(&rules, system, context, |inputs| {
        build_plan(inputs).map_err(CliError::from)
    })?;
    let text: String = match args.format {
        ReportFormat::Text => render_plan(&plan, &hash, context.localizer)?,
        ReportFormat::Json => plan_report::to_json(&plan)?,
        ReportFormat::Markdown => plan_report::to_markdown(&plan, context.localizer)?,
        ReportFormat::Html => plan_to_html(&plan, context.localizer)?,
    }; // End of match format.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn plan.

/// Builds a plan over `rules` with `build` (the plain builder, or a stricter one such as the
/// privacy route's), hashes it and saves it in the data folder for `clean run`.
///
/// # Errors
///
/// Exclusion, known-folder, plan, hash and file errors.
pub(crate) fn build_saved_plan(
    rules: &RuleSet,
    system: CareSystem<'_>,
    context: &CareContext<'_>,
    build: impl FnOnce(&PlanInputs<'_>) -> Result<CleanupPlan, CliError>,
) -> Result<(CleanupPlan, PlanHash), CliError> {
    let exclusions: ExclusionList = load_exclusions(context.data)?;
    let protected: ProtectedPaths = protected_paths(system.folders)?;
    // Without an override every item goes to the store on its own volume.
    let quarantine_root: Option<PathBuf> = system.quarantine_volume.map(store_root);
    let now: FileTime = (context.now)();
    let inputs = PlanInputs {
        volume: system.volume,
        folders: system.folders,
        sync_roots: system.sync_roots,
        in_use: system.in_use,
        processes: system.processes,
        rules,
        exclusions: &exclusions,
        protected: &protected,
        quarantine_root: quarantine_root.as_deref(),
        os_build: system.os_build,
        now,
        id: new_plan_id(now),
        cancel: context.cancel,
    };
    let plan: CleanupPlan = build(&inputs)?;
    let hash: PlanHash = plan_hash(&plan)?;

    save_plan(context.data, &plan)?;
    Ok((plan, hash))
} // End of fn build_saved_plan.

/// `candor clean run`: confirms the saved plan by its hash, then shows (`--dry-run`) or runs
/// the selected items and records the run in history, the audit log, reports and the log.
///
/// # Errors
///
/// [`CliError::PlanNotFound`], the hash mismatch, [`CliError::NothingSelected`],
/// [`CliError::NeedsAdmin`], and executor, history and file errors.
pub fn run(
    args: &CleanRunArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let plan: CleanupPlan = load_plan(context.data, &args.plan_id)?;

    // A privacy cookie line is refused while its browser runs, re-checked here at run time.
    recheck_before_execution(&plan, system.processes, context.cancel)?;

    let presented: PlanHash = args.confirm.trim().parse()?;
    let selected: Vec<ItemId> = selection(&plan, args.items.as_deref());
    let confirmed: ConfirmedPlan = ConfirmedPlan::confirm(
        plan,
        &presented,
        &selected,
        ConfirmChannel::Cli,
        (context.now)(),
    )?;
    let has_selection = confirmed.selected_items().next().is_some();

    if !has_selection {
        return Err(CliError::NothingSelected);
    } // End of if not has_selection.

    // Reloaded now, not at planning time: an exclusion added since then must still apply.
    let exclusions: ExclusionList = load_exclusions(context.data)?;

    if args.dry_run {
        let preview: String = preview_text(&confirmed, &exclusions, context.localizer);

        emit(context.out, &preview)?;
        return Ok(Finish::Done);
    } // End of if dry_run.

    check_admin(&confirmed, args.allow_admin)?;
    execute(args, &confirmed, &exclusions, system, context)
} // End of fn run.

/// Runs the confirmed plan and records it.
fn execute(
    args: &CleanRunArgs,
    confirmed: &ConfirmedPlan,
    exclusions: &ExclusionList,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let started_at: FileTime = (context.now)();
    let protected: ProtectedPaths = protected_paths(system.folders)?;
    let io: QuarantineIo<'_> = quarantine_io(&system);
    let mut store: VolumeStores<'_> = VolumeStores::new(io, system.quarantine_volume);
    let mut audit: FileAuditSink = FileAuditSink::open(&context.data.audit())?;
    let mut notice = PrintedNotice {
        localizer: context.localizer,
        out: &mut *context.notices,
    };
    let clock = || (context.now)();
    let deps = ExecutorDeps {
        identity: system.identity,
        in_use: system.in_use,
        free_space: system.free_space,
        recycle_bin: system.recycle_bin,
        file_ops: system.file_ops,
        volume: system.volume,
        runner: system.runner,
        elevation: system.elevation,
        exclusions,
        protected: &protected,
        quarantine: &mut store,
        audit: &mut audit,
        notice: &mut notice,
        clock: &clock,
        cancel: context.cancel,
    };
    let summary: ExecutionSummary = Executor::new(deps).run(confirmed)?;
    let finished_at: FileTime = (context.now)();
    let reports: Vec<PathBuf> = save_run_reports(
        context.data,
        confirmed,
        &summary,
        started_at,
        context.localizer,
    )?;
    let record: HistoryRecord =
        history_record(confirmed, &summary, started_at, finished_at, reports);
    let history_id: i64 = open_history(context.data)?.insert(&record)?;

    log_results(confirmed, &summary);

    let text: String = match args.format {
        ReportFormat::Text => render_run(&summary, history_id, context.localizer)?,
        ReportFormat::Json => execution_report::to_json(confirmed, &summary)?,
        ReportFormat::Markdown => {
            execution_report::to_markdown(confirmed, &summary, context.localizer)?
        }
        ReportFormat::Html => execution_to_html(confirmed, &summary, context.localizer)?,
    }; // End of match format.

    emit(context.out, &text)?;
    Ok(finish_of(&summary, context.cancel.is_cancelled()))
} // End of fn execute.

/// Prints the reason before the elevated helper starts (the UAC prompt follows).
struct PrintedNotice<'a> {
    localizer: &'a Localizer,
    out: &'a mut dyn Write,
} // End of struct PrintedNotice.

impl ElevationNotice for PrintedNotice<'_> {
    fn before_elevation(&mut self, record: &ElevationRecord) {
        let reason: String = render(self.localizer, &record.reason);
        let program: String = record.program.relative_path().to_owned();
        let text: String = line(
            self.localizer,
            "cli-clean-elevation-notice",
            &[("program", program), ("reason", reason)],
        );

        // The notice is best effort: an unwritable standard error must not stop a confirmed
        // step, and the reason is also in the execution report.
        let _written = writeln!(self.out, "{text}").and_then(|()| self.out.flush());
    } // End of fn before_elevation.
} // End of impl ElevationNotice for PrintedNotice.

/// Refuses a scheduled plan without rules or with a rule id that a task argument could not
/// carry (checked before the rule file is read, so "all rules" is never the scheduled default).
fn check_scheduled_rule_ids(rule_ids: &[String]) -> Result<(), CliError> {
    let has_no_rules = rule_ids.is_empty();

    if has_no_rules {
        return Err(ScheduleError::CleanWithoutRules.into());
    } // End of if has_no_rules.

    let unsafe_id: Option<&String> = rule_ids.iter().find(|id| !is_argument_safe_rule_id(id));

    match unsafe_id {
        Some(rule_id) => Err(ScheduleError::InvalidRuleId {
            rule_id: rule_id.clone(),
        }
        .into()),
        None => Ok(()),
    } // End of match unsafe_id.
} // End of fn check_scheduled_rule_ids.

/// Refuses a scheduled plan whose narrowed rule set holds a rule that is not Safe (scheduled
/// cleaning is Safe-only).
fn check_scheduled_rules_safe(rules: &RuleSet) -> Result<(), CliError> {
    let not_safe: Option<&str> = rules
        .rules()
        .iter()
        .find(|rule| rule.risk != RiskLevel::Safe)
        .map(|rule| rule.id.as_str());

    match not_safe {
        Some(rule_id) => Err(ScheduleError::RuleNotSafe {
            rule_id: rule_id.to_owned(),
        }
        .into()),
        None => Ok(()),
    } // End of match not_safe.
} // End of fn check_scheduled_rules_safe.

/// Loads the rule file (or the built-in one) and keeps only `rule_ids` when any are given.
fn load_rules(file: Option<&Path>, rule_ids: &[String]) -> Result<RuleSet, CliError> {
    let text: String = match file {
        Some(path) => {
            std::fs::read_to_string(path).map_err(|source| CliError::read_file(path, source))?
        }
        None => BUILT_IN_RULES.to_owned(),
    }; // End of match file.
    let rules: RuleSet = load_rule_set(&text)?;
    let is_all = rule_ids.is_empty();

    if is_all {
        return Ok(rules);
    } // End of if is_all.

    let unknown: Option<&String> = rule_ids.iter().find(|id| rules.rule(id).is_none());

    if let Some(id) = unknown {
        return Err(CliError::UnknownRule { id: id.clone() });
    } // End of if let unknown.

    let source = RuleSetSource {
        schema: SUPPORTED_SCHEMA,
        ruleset: rules.id().clone(),
        rules: rules
            .rules()
            .iter()
            .filter(|rule| rule_ids.contains(&rule.id))
            .cloned()
            .collect(),
    };

    // The hash stays the file's: every plan item still names the exact file it came from.
    Ok(RuleSet::new(source, rules.hash()))
} // End of fn load_rules.

/// A new plan id from the planning time (100 ns ticks are unique per machine in practice).
fn new_plan_id(now: FileTime) -> PlanId {
    PlanId(format!("plan-{:016x}", now.0))
} // End of fn new_plan_id.

/// Saves `plan` as `<data>\plans\<id>.json`.
pub(crate) fn save_plan(data: &DataDir, plan: &CleanupPlan) -> Result<(), CliError> {
    let path: PathBuf = data.plan_file(&plan.id.0)?;
    let json: String = serde_json::to_string_pretty(plan)?;

    write_file(&path, &json)
} // End of fn save_plan.

/// Loads a saved plan.
fn load_plan(data: &DataDir, plan_id: &str) -> Result<CleanupPlan, CliError> {
    let path: PathBuf = data.plan_file(plan_id)?;
    let Some(json) = read_optional(&path)? else {
        return Err(CliError::PlanNotFound {
            id: plan_id.to_owned(),
        });
    }; // End of let-else json.

    let plan: CleanupPlan = match serde_json::from_str(&json) {
        Ok(plan) => plan,
        Err(_) => return Err(CliError::PlanUnreadable { path }),
    }; // End of match from_str.
    // A plan saved by another version may mean something else by the same fields.
    let is_known_schema = plan.schema_version == PLAN_SCHEMA_VERSION;

    if is_known_schema {
        Ok(plan)
    } else {
        Err(CliError::PlanUnreadable { path })
    } // End of if is_known_schema.
} // End of fn load_plan.

/// The `--item` ids, or the pre-selected items (Review and cloud-warned items never are).
fn selection(plan: &CleanupPlan, items: Option<&[u32]>) -> Vec<ItemId> {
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

/// Refuses a run whose selection needs administrator rights unless `--allow-admin` was given:
/// no default command asks for them.
fn check_admin(confirmed: &ConfirmedPlan, allow_admin: bool) -> Result<(), CliError> {
    let admin_items: Vec<String> = confirmed
        .selected_items()
        .filter(|item| item.needs_admin())
        .map(|item| item.id.0.to_string())
        .collect();
    let is_refused = !admin_items.is_empty() && !allow_admin;

    if is_refused {
        return Err(CliError::NeedsAdmin {
            items: admin_items.join(", "),
        });
    } // End of if is_refused.

    Ok(())
} // End of fn check_admin.

/// The dry-run preview of a confirmed plan.
fn preview_text(
    confirmed: &ConfirmedPlan,
    exclusions: &ExclusionList,
    localizer: &Localizer,
) -> String {
    let lines: Vec<PreviewLine<'_>> = confirmed
        .selected_items()
        .map(|item| PreviewLine {
            item,
            skip: exclusion_now(exclusions, item),
        })
        .collect();
    // An item that would be skipped now moves nothing, so it holds nothing until purge.
    let held: u64 = held_until_purge(
        lines
            .iter()
            .filter(|preview| preview.skip.is_none())
            .map(|preview| preview.item),
    );

    render_preview(&lines, &confirmed.hash(), held, localizer)
} // End of fn preview_text.

/// The exclusion that now covers `item`, as a message.
fn exclusion_now(exclusions: &ExclusionList, item: &PlanItem) -> Option<Message> {
    let query = ExclusionQuery {
        path: &item.path,
        file_key: item.file_key,
        rule_id: &item.rule.rule_id,
    };

    exclusions
        .matching(&query)
        .map(|hit| candor_os::ToMessage::to_message(&hit))
} // End of fn exclusion_now.

/// Writes the JSON and Markdown reports of a run; returns their paths.
fn save_run_reports(
    data: &DataDir,
    confirmed: &ConfirmedPlan,
    summary: &ExecutionSummary,
    started_at: FileTime,
    localizer: &Localizer,
) -> Result<Vec<PathBuf>, CliError> {
    let stem: String = format!("{}-run-{:016x}", confirmed.plan().id.0, started_at.0);
    let json_path: PathBuf = data.reports().join(format!("{stem}.json"));
    let markdown_path: PathBuf = data.reports().join(format!("{stem}.md"));
    let json: String = execution_report::to_json(confirmed, summary)?;
    let markdown: String = execution_report::to_markdown(confirmed, summary, localizer)?;

    write_file(&json_path, &json)?;
    write_file(&markdown_path, &markdown)?;
    Ok(vec![json_path, markdown_path])
} // End of fn save_run_reports.

/// The history record of a run (history refuses it without before and after free space).
fn history_record(
    confirmed: &ConfirmedPlan,
    summary: &ExecutionSummary,
    started_at: FileTime,
    finished_at: FileTime,
    report_paths: Vec<PathBuf>,
) -> HistoryRecord {
    let mut rules: Vec<RuleRef> = Vec::new();

    for item in confirmed.selected_items() {
        let is_new = !rules.contains(&item.rule);

        if is_new {
            rules.push(item.rule.clone());
        } // End of if is_new.
    } // End of for item.

    let items_done: u64 = summary
        .results
        .iter()
        .filter(|result| result.outcome == ActionOutcome::Done)
        .fold(0_u64, |count, _| count.saturating_add(1));

    HistoryRecord {
        id: 0,
        kind: HistoryKind::Cleanup,
        started_at,
        finished_at,
        plan_hash: Some(summary.plan_hash),
        rules,
        items_done,
        measurements: summary.measurements.clone(),
        report_paths,
        audit_head: summary.audit_head.map(|receipt| receipt.hash),
        limitations: summary.limitations.clone(),
    }
} // End of fn history_record.

/// One decision event per item in the diagnostic log (paths, never content).
fn log_results(confirmed: &ConfirmedPlan, summary: &ExecutionSummary) {
    for result in &summary.results {
        let Some(item) = confirmed.plan().item(result.item) else {
            continue;
        }; // End of let-else item.

        log_result(&summary.plan_id.0, item, result);
    } // End of for result.
} // End of fn log_results.

/// The decision event of one item.
fn log_result(session: &str, item: &PlanItem, result: &ActionResult) {
    let file_key: Option<String> = item.file_key.map(|key| key.to_string());
    let (decision, reason): (&str, String) = match &result.outcome {
        ActionOutcome::Done => ("done", String::new()),
        ActionOutcome::Skipped { reason } => ("skipped", format!("{reason:?}")),
        ActionOutcome::Failed { error } => ("failed", error.id().to_owned()),
    }; // End of match outcome.
    let event = DecisionEvent {
        session,
        rule_id: &item.rule.rule_id,
        risk: risk_id(item.risk),
        path: &item.path,
        file_key: file_key.as_deref(),
        decision,
        reason: &reason,
        bytes: Some(item.allocated_size),
        os_code: None,
        error_chain: None,
    };

    log_decision(&event);
} // End of fn log_result.

/// Problems when any item failed, cancelled after Ctrl+C.
fn finish_of(summary: &ExecutionSummary, was_cancelled: bool) -> Finish {
    let has_failures = summary
        .results
        .iter()
        .any(|result| matches!(result.outcome, ActionOutcome::Failed { .. }));

    if was_cancelled {
        Finish::Cancelled
    } else if has_failures {
        Finish::Problems
    } else {
        Finish::Done
    } // End of if was_cancelled.
} // End of fn finish_of.
