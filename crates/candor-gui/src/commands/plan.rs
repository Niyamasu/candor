//! The cleaning page: build a plan (every item with its size and reason; Review items never
//! pre-selected), then execute only a plan id the core issued, with a dry run first.
//!
//! Same composition as the CLI's `clean plan` / `clean run`, over candor-core only: the plan
//! is kept in memory by id; `plan_execute` confirms it by its hash
//! ([`ConfirmedPlan::confirm`] refuses any other hash), reloads the exclusion list, refuses a
//! selection that needs administrator rights (the GUI never elevates), and the executor
//! re-checks every item (in use, protected, excluded, changed, cloud-only) right before it
//! acts, measuring free space before and after.

use std::collections::BTreeMap;
use std::path::PathBuf;

use candor_core::audit::FileAuditSink;
use candor_core::cleaning::{
    CleanupPlan, ConfirmChannel, ConfirmedPlan, ExclusionList, ExclusionQuery, ItemId, PlanAction,
    PlanHash, PlanId, PlanInputs, PlanItem, ProtectedPaths, RuleRef, held_until_purge, plan_hash,
};
use candor_core::execute::{
    ActionOutcome, ActionResult, ExecutionSummary, Executor, ExecutorDeps, VolumeMeasurement,
};
use candor_core::history::{HistoryKind, HistoryRecord, HistoryStore};
use candor_core::privacy::recheck_before_execution;
use candor_core::quarantine::store_root;
use candor_os::cleaning::KnownFolders;
use candor_os::{CancelToken, FileTime, Message, OsOperation, ToMessage};
use candor_rules::{RiskLevel, RuleSet, RuleSetSource, SUPPORTED_SCHEMA, load_rule_set};
use serde::Serialize;

use crate::commands::session::{
    AUDIT_DIR, ActionServices, DRY_RUN_FIRST_ID, EXCLUSIONS_FILE, HISTORY_FILE, NEEDS_ADMIN_ID,
    NOTHING_SELECTED_ID, NoElevation, NoNotice, PLAN_UNKNOWN_ID, PendingPlan, RecycledRecord,
    VolumeStores, core_error, data_path, ensure_dir, io_error, message_error, quarantine_io,
    render_text, run_blocking,
};
use crate::error::GuiError;
use crate::state::{GuiState, lock};
use crate::text::GuiText;

/// The built-in rule file, embedded so the program needs no file beside it (the CLI embeds
/// the same file).
pub const BUILT_IN_RULES: &str = include_str!("../../../../rules/windows-core.toml");
/// The message id of a rule id the rule file does not have.
pub const UNKNOWN_RULE_ID: &str = "gui-error-unknown-rule";
/// The message id of a dry-run line for an item that needs administrator rights.
pub const SKIP_NEEDS_ADMIN_ID: &str = "gui-skip-needs-admin";

/// One item of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanItemView {
    /// The item's position in the plan (what the frontend sends back to select it).
    pub index: u32,
    /// The path, for display.
    pub path: String,
    /// The bytes it frees (allocated size).
    pub bytes: u64,
    /// The rendered reason (the rule's description).
    pub reason: String,
    /// `safe`, `review` or `advanced`.
    pub risk: String,
    /// True when pre-selected (Safe items only).
    pub selected: bool,
    /// Rendered warnings (synced to the cloud, same-disk quarantine, needs administrator).
    pub warnings: Vec<String>,
} // End of struct PlanItemView.

/// A plan waiting for confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanView {
    /// The id `plan_execute` accepts.
    pub plan_id: String,
    /// The plan hash `plan_execute` must send back.
    pub plan_hash: String,
    /// Every item.
    pub items: Vec<PlanItemView>,
    /// The bytes of the selected items.
    pub selected_bytes: u64,
    /// Rendered plan-level notes ("what will be lost" first for privacy plans).
    pub notes: Vec<String>,
} // End of struct PlanView.

/// One item the execution skipped or failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkipView {
    /// The path, for display.
    pub path: String,
    /// The rendered reason.
    pub reason: String,
} // End of struct SkipView.

/// What an execution (or its dry run) did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionView {
    /// True for a dry run (nothing changed).
    pub dry_run: bool,
    /// Items done (or that would be done).
    pub done: u32,
    /// Free space measured after minus before, when every touched volume was measured.
    pub freed_bytes: Option<u64>,
    /// Skipped or failed items.
    pub skipped: Vec<SkipView>,
    /// Rendered run-level notes (bytes held until purge, what could not be measured).
    pub notes: Vec<String>,
} // End of struct ExecutionView.

/// Builds a cleaning plan from the named rules (every built-in rule when empty).
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn plan_build(
    app: tauri::AppHandle,
    rule_ids: Vec<String>,
) -> Result<PlanView, GuiError> {
    run_blocking(app, move |state| build_plan(state, &rule_ids)).await
} // End of fn plan_build.

/// Executes (or dry-runs) the selected items of a pending plan.
///
/// # Errors
///
/// [`GuiError`] with the core's message; a hash that does not match the pending plan is refused.
#[tauri::command]
pub async fn plan_execute(
    app: tauri::AppHandle,
    plan_id: String,
    plan_hash: String,
    selected: Vec<u32>,
    dry_run: bool,
) -> Result<ExecutionView, GuiError> {
    run_blocking(app, move |state| {
        execute_plan(state, &plan_id, &plan_hash, &selected, dry_run)
    })
    .await
} // End of fn plan_execute.

/// Builds a plan (read-only: nothing on disk changes) and stores it as pending.
///
/// # Errors
///
/// [`GuiError`]: unavailable services, an unknown rule id, a malformed exclusion list, or the
/// core's plan error.
pub fn build_plan(state: &GuiState, rule_ids: &[String]) -> Result<PlanView, GuiError> {
    let plan: CleanupPlan = {
        let mut session = lock(&state.actions);
        let sequence: u64 = session.next_plan_sequence();
        let services: &ActionServices = session.services_or(&state.text)?;

        new_plan(state, services, rule_ids, sequence)?
    }; // End of block plan.
    let notes: Vec<String> = plan_notes(&state.text, &plan);

    store_pending(state, plan, notes)
} // End of fn build_plan.

/// Executes the selected items of a pending plan, or shows what would happen (`dry_run`).
///
/// # Errors
///
/// [`GuiError`]: `gui-error-plan-unknown` for an id the session does not hold, the core's
/// hash mismatch, an unknown or not selectable item, `gui-error-nothing-selected`,
/// `gui-error-dry-run-first` for a real run whose exact selection had no dry run,
/// `gui-error-needs-admin`, and the executor's or history's error.
pub fn execute_plan(
    state: &GuiState,
    plan_id: &str,
    plan_hash: &str,
    selected: &[u32],
    dry_run: bool,
) -> Result<ExecutionView, GuiError> {
    let text: &GuiText = &state.text;
    let presented: PlanHash = plan_hash
        .trim()
        .parse()
        .map_err(|error| core_error(text, error))?;
    let selection: Vec<u32> = normalized_selection(selected);
    let mut session = lock(&state.actions);
    let services: &ActionServices = session.services_or(text)?;
    let pending: &PendingPlan = session
        .pending
        .get(plan_id)
        .ok_or_else(|| message_error(text, PLAN_UNKNOWN_ID))?;
    let confirmed: ConfirmedPlan = confirm(text, services, pending, &presented, selected)?;
    let was_dry_run = pending.dry_run_selection.as_ref() == Some(&selection);
    // Reloaded now, not at planning time: an exclusion added since then must still apply.
    let exclusions: ExclusionList = load_exclusions(state)?;

    if dry_run {
        let preview: ExecutionView = dry_run_view(text, &confirmed, &exclusions);

        remember_dry_run(&mut session.pending, plan_id, selection);
        return Ok(preview);
    } // End of if dry_run.

    if !was_dry_run {
        return Err(message_error(text, DRY_RUN_FIRST_ID));
    } // End of if not was_dry_run.

    check_admin(text, &confirmed)?;

    let run: RunOutcome = run_confirmed(state, services, &confirmed, &exclusions)?;

    session.pending.remove(plan_id);
    session.recycled.extend(run.recycled);
    session.last_execution = Some((confirmed, run.summary));
    Ok(run.view)
} // End of fn execute_plan.

/// Stores `plan` as pending and returns its view; `plan_build` and `privacy_plan` both use it,
/// so every destructive action goes through the same confirmation path.
///
/// # Errors
///
/// [`GuiError`] with the core's message when the plan cannot be hashed.
pub fn store_pending(
    state: &GuiState,
    plan: CleanupPlan,
    notes: Vec<String>,
) -> Result<PlanView, GuiError> {
    let text: &GuiText = &state.text;
    let hash: PlanHash = plan_hash(&plan).map_err(|error| core_error(text, error))?;
    let view: PlanView = plan_view(text, &plan, &hash, notes);
    let mut session = lock(&state.actions);
    let id: String = plan.id.0.clone();

    session.last_plan = Some(plan.clone());
    session.pending.insert(
        id,
        PendingPlan {
            plan,
            plan_hash: hash,
            dry_run_selection: None,
        },
    );
    Ok(view)
} // End of fn store_pending.

/// `selected` sorted with duplicates removed, so the dry run and the real run compare equal
/// for the same set of items whatever order the page sends them in.
fn normalized_selection(selected: &[u32]) -> Vec<u32> {
    let mut selection: Vec<u32> = selected.to_vec();

    selection.sort_unstable();
    selection.dedup();
    selection
} // End of fn normalized_selection.

/// Records `selection` as the dry-run selection of the pending plan `plan_id`.
fn remember_dry_run(
    pending: &mut BTreeMap<String, PendingPlan>,
    plan_id: &str,
    selection: Vec<u32>,
) {
    if let Some(plan) = pending.get_mut(plan_id) {
        plan.dry_run_selection = Some(selection);
    } // End of if let plan.
} // End of fn remember_dry_run.

/// What a real run produced.
struct RunOutcome {
    /// The executor's summary.
    summary: ExecutionSummary,
    /// The items sent to the Recycle Bin.
    recycled: Vec<RecycledRecord>,
    /// The view returned to the frontend.
    view: ExecutionView,
} // End of struct RunOutcome.

/// Builds the core plan from the rules, exclusions and protected paths.
fn new_plan(
    state: &GuiState,
    services: &ActionServices,
    rule_ids: &[String],
    sequence: u64,
) -> Result<CleanupPlan, GuiError> {
    let text: &GuiText = &state.text;
    let rules: RuleSet = load_rules(text, rule_ids)?;
    let exclusions: ExclusionList = load_exclusions(state)?;
    let protected: ProtectedPaths = protected_paths(text, services.folders.as_ref())?;
    // Without an override every item goes to the store on its own volume.
    let quarantine_root: Option<PathBuf> = services.quarantine_volume.as_deref().map(store_root);
    let now: FileTime = (services.clock)();
    let cancel = CancelToken::new();
    let inputs = PlanInputs {
        volume: state.volume.as_ref(),
        folders: services.folders.as_ref(),
        sync_roots: services.sync_roots.as_ref(),
        in_use: services.in_use.as_ref(),
        processes: services.processes.as_ref(),
        rules: &rules,
        exclusions: &exclusions,
        protected: &protected,
        quarantine_root: quarantine_root.as_deref(),
        os_build: services.os_build,
        now,
        id: PlanId(format!("plan-{:016x}-{sequence}", now.0)),
        cancel: &cancel,
    };

    candor_core::cleaning::build_plan(&inputs).map_err(|error| core_error(text, error))
} // End of fn new_plan.

/// The built-in rules, keeping only `rule_ids` when any are given.
fn load_rules(text: &GuiText, rule_ids: &[String]) -> Result<RuleSet, GuiError> {
    let rules: RuleSet = load_rule_set(BUILT_IN_RULES).map_err(|error| core_error(text, error))?;
    let is_all = rule_ids.is_empty();

    if is_all {
        return Ok(rules);
    } // End of if is_all.

    let unknown: Option<&String> = rule_ids.iter().find(|id| rules.rule(id).is_none());

    if let Some(id) = unknown {
        let message = Message::new(UNKNOWN_RULE_ID).with_arg("id", id.clone());

        return Err(GuiError::from_message(text, &message));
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

/// The exclusion list from the data folder (empty when the file does not exist yet); the
/// cleaning and privacy plans both read it here.
///
/// # Errors
///
/// [`GuiError`] when the file exists but cannot be read or parsed.
pub(crate) fn load_exclusions(state: &GuiState) -> Result<ExclusionList, GuiError> {
    let text: &GuiText = &state.text;
    let path: PathBuf = data_path(state, EXCLUSIONS_FILE);
    let content: String = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ExclusionList::default());
        }
        Err(error) => return Err(io_error(text, OsOperation::ReadContent, &path, error)),
    }; // End of match read_to_string.

    ExclusionList::from_toml(&content).map_err(|error| core_error(text, error))
} // End of fn load_exclusions.

/// The protected-path policy: the core's cleaning policy ([`ProtectedPaths::for_cleaning`]).
fn protected_paths(text: &GuiText, folders: &dyn KnownFolders) -> Result<ProtectedPaths, GuiError> {
    ProtectedPaths::for_cleaning(folders).map_err(|error| core_error(text, error))
} // End of fn protected_paths.

/// The plan-level notes: what pre-selected quarantine items keep using until purge.
fn plan_notes(text: &GuiText, plan: &CleanupPlan) -> Vec<String> {
    let held: u64 = held_until_purge(plan.items.iter().filter(|item| is_preselected(item)));
    let mut notes: Vec<String> = Vec::new();

    if held > 0 {
        let message = Message::new("plan-quarantine-same-volume-note").with_arg("bytes", held);

        notes.push(render_text(text, &message));
    } // End of if held.

    notes
} // End of fn plan_notes.

/// Pre-selected for the GUI: the core's pre-selection, and Safe only (Review never is).
fn is_preselected(item: &PlanItem) -> bool {
    item.preselected && item.risk == RiskLevel::Safe
} // End of fn is_preselected.

/// The view of a stored plan.
fn plan_view(text: &GuiText, plan: &CleanupPlan, hash: &PlanHash, notes: Vec<String>) -> PlanView {
    let items: Vec<PlanItemView> = plan
        .items
        .iter()
        .map(|item| item_view(text, item))
        .collect();
    let selected_bytes: u64 = items
        .iter()
        .filter(|item| item.selected)
        .fold(0_u64, |total, item| total.saturating_add(item.bytes));

    PlanView {
        plan_id: plan.id.0.clone(),
        plan_hash: hash.to_string(),
        items,
        selected_bytes,
        notes,
    }
} // End of fn plan_view.

/// The view of one plan item.
fn item_view(text: &GuiText, item: &PlanItem) -> PlanItemView {
    PlanItemView {
        index: item.id.0,
        path: item.path.display().to_string(),
        bytes: item.allocated_size,
        reason: render_text(text, &item.reason),
        risk: risk_id(item.risk).to_owned(),
        selected: is_preselected(item),
        warnings: item_warnings(text, item),
    }
} // End of fn item_view.

/// The warnings of one item, rendered.
fn item_warnings(text: &GuiText, item: &PlanItem) -> Vec<String> {
    let mut warnings: Vec<String> = Vec::new();

    if let Some(provider) = &item.cloud_warning {
        let message =
            Message::new("plan-cloud-warning").with_arg("provider", provider.name.clone());

        warnings.push(render_text(text, &message));
    } // End of if let provider.

    let is_quarantine = item.action == PlanAction::Quarantine;

    if is_quarantine {
        let message = Message::new("quarantine-frees-nothing-until-purge");

        warnings.push(render_text(text, &message));
    } // End of if is_quarantine.

    if item.needs_admin() {
        let message = Message::new(SKIP_NEEDS_ADMIN_ID);

        warnings.push(render_text(text, &message));
    } // End of if needs_admin.

    warnings
} // End of fn item_warnings.

/// The frontend's risk code.
pub(crate) fn risk_id(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "safe",
        RiskLevel::Review => "review",
        RiskLevel::Advanced => "advanced",
    } // End of match risk.
} // End of fn risk_id.

/// Confirms the pending plan with the presented hash and the selected items.
fn confirm(
    text: &GuiText,
    services: &ActionServices,
    pending: &PendingPlan,
    presented: &PlanHash,
    selected: &[u32],
) -> Result<ConfirmedPlan, GuiError> {
    // A privacy cookie line is refused while its browser runs, re-checked right before the
    // run (seam fix by the Phase 5 integrator: the privacy route shares this path).
    recheck_before_execution(
        &pending.plan,
        services.processes.as_ref(),
        &CancelToken::new(),
    )
    .map_err(|error| core_error(text, error))?;

    let ids: Vec<ItemId> = selected.iter().map(|index| ItemId(*index)).collect();
    let now: FileTime = (services.clock)();
    let confirmed: ConfirmedPlan = ConfirmedPlan::confirm(
        pending.plan.clone(),
        presented,
        &ids,
        ConfirmChannel::Gui,
        now,
    )
    .map_err(|error| core_error(text, error))?;
    let has_selection = confirmed.selected_items().next().is_some();

    if !has_selection {
        return Err(message_error(text, NOTHING_SELECTED_ID));
    } // End of if not has_selection.

    Ok(confirmed)
} // End of fn confirm.

/// Refuses a selection that needs administrator rights: no GUI command asks for them.
fn check_admin(text: &GuiText, confirmed: &ConfirmedPlan) -> Result<(), GuiError> {
    let admin_items: Vec<String> = confirmed
        .selected_items()
        .filter(|item| item.needs_admin())
        .map(|item| item.id.0.to_string())
        .collect();
    let is_refused = !admin_items.is_empty();

    if is_refused {
        let message = Message::new(NEEDS_ADMIN_ID).with_arg("items", admin_items.join(", "));

        return Err(GuiError::from_message(text, &message));
    } // End of if is_refused.

    Ok(())
} // End of fn check_admin.

/// What the run would do: every selected item, minus those an exclusion now covers or that
/// need administrator rights. Nothing is changed.
fn dry_run_view(
    text: &GuiText,
    confirmed: &ConfirmedPlan,
    exclusions: &ExclusionList,
) -> ExecutionView {
    let mut done: u32 = 0;
    let mut skipped: Vec<SkipView> = Vec::new();

    for item in confirmed.selected_items() {
        match preview_refusal(exclusions, item) {
            Some(reason) => skipped.push(skip_view(text, item, &reason)),
            None => done = done.saturating_add(1),
        } // End of match preview_refusal.
    } // End of for item.

    ExecutionView {
        dry_run: true,
        done,
        freed_bytes: None,
        skipped,
        notes: preview_notes(text, confirmed, exclusions),
    }
} // End of fn dry_run_view.

/// Why the run would skip `item` now, if it would.
fn preview_refusal(exclusions: &ExclusionList, item: &PlanItem) -> Option<Message> {
    let query = ExclusionQuery {
        path: &item.path,
        file_key: item.file_key,
        rule_id: &item.rule.rule_id,
    };
    let excluded: Option<Message> = exclusions.matching(&query).map(|hit| hit.to_message());

    excluded.or_else(|| {
        item.needs_admin()
            .then(|| Message::new(SKIP_NEEDS_ADMIN_ID))
    })
} // End of fn preview_refusal.

/// The dry run's notes: the bytes that would stay used until purge.
fn preview_notes(
    text: &GuiText,
    confirmed: &ConfirmedPlan,
    exclusions: &ExclusionList,
) -> Vec<String> {
    let held: u64 = held_until_purge(
        confirmed
            .selected_items()
            .filter(|item| preview_refusal(exclusions, item).is_none()),
    );
    let mut notes: Vec<String> = Vec::new();

    if held > 0 {
        let message = Message::new("plan-quarantine-same-volume-note").with_arg("bytes", held);

        notes.push(render_text(text, &message));
    } // End of if held.

    notes
} // End of fn preview_notes.

/// The skip line of `item`.
fn skip_view(text: &GuiText, item: &PlanItem, reason: &Message) -> SkipView {
    SkipView {
        path: item.path.display().to_string(),
        reason: render_text(text, reason),
    }
} // End of fn skip_view.

/// Runs the confirmed plan through the executor and records it in history.
fn run_confirmed(
    state: &GuiState,
    services: &ActionServices,
    confirmed: &ConfirmedPlan,
    exclusions: &ExclusionList,
) -> Result<RunOutcome, GuiError> {
    let text: &GuiText = &state.text;
    let started_at: FileTime = (services.clock)();
    let protected: ProtectedPaths = protected_paths(text, services.folders.as_ref())?;

    ensure_dir(text, state.data.dir())?;

    let summary: ExecutionSummary = execute(state, services, confirmed, exclusions, &protected)?;
    let finished_at: FileTime = (services.clock)();
    let record: HistoryRecord = history_record(confirmed, &summary, started_at, finished_at);
    let mut history: HistoryStore = HistoryStore::open(&data_path(state, HISTORY_FILE))
        .map_err(|error| core_error(text, error))?;

    history
        .insert(&record)
        .map_err(|error| core_error(text, error))?;

    let recycled: Vec<RecycledRecord> =
        recycled_records(confirmed, &summary, started_at, finished_at);
    let view: ExecutionView = execution_view(text, confirmed, &summary);

    Ok(RunOutcome {
        summary,
        recycled,
        view,
    })
} // End of fn run_confirmed.

/// The executor run itself (audit log, per-volume quarantine stores, no elevation).
fn execute(
    state: &GuiState,
    services: &ActionServices,
    confirmed: &ConfirmedPlan,
    exclusions: &ExclusionList,
    protected: &ProtectedPaths,
) -> Result<ExecutionSummary, GuiError> {
    let text: &GuiText = &state.text;
    let io = quarantine_io(services, state.volume.as_ref());
    let mut store = VolumeStores::new(io, services.quarantine_volume.as_deref());
    let mut audit: FileAuditSink = FileAuditSink::open(&data_path(state, AUDIT_DIR))
        .map_err(|error| core_error(text, error))?;
    let mut notice = NoNotice;
    let clock = || (services.clock)();
    let cancel = CancelToken::new();
    let deps = ExecutorDeps {
        identity: services.identity.as_ref(),
        in_use: services.in_use.as_ref(),
        free_space: services.free_space.as_ref(),
        recycle_bin: services.recycle_bin.as_ref(),
        file_ops: services.file_ops.as_ref(),
        volume: state.volume.as_ref(),
        runner: services.runner.as_ref(),
        elevation: &NoElevation,
        exclusions,
        protected,
        quarantine: &mut store,
        audit: &mut audit,
        notice: &mut notice,
        clock: &clock,
        cancel: &cancel,
    };

    Executor::new(deps)
        .run(confirmed)
        .map_err(|error| core_error(text, error))
} // End of fn execute.

/// The history record of a run (history refuses it without before and after free space).
fn history_record(
    confirmed: &ConfirmedPlan,
    summary: &ExecutionSummary,
    started_at: FileTime,
    finished_at: FileTime,
) -> HistoryRecord {
    let mut rules: Vec<RuleRef> = Vec::new();

    for item in confirmed.selected_items() {
        let is_new = !rules.contains(&item.rule);

        if is_new {
            rules.push(item.rule.clone());
        } // End of if is_new.
    } // End of for item.

    HistoryRecord {
        id: 0,
        kind: HistoryKind::Cleanup,
        started_at,
        finished_at,
        plan_hash: Some(summary.plan_hash),
        rules,
        items_done: count_done(summary),
        measurements: summary.measurements.clone(),
        report_paths: Vec::new(),
        audit_head: summary.audit_head.map(|receipt| receipt.hash),
        limitations: summary.limitations.clone(),
    }
} // End of fn history_record.

/// How many items the run did.
fn count_done(summary: &ExecutionSummary) -> u64 {
    summary
        .results
        .iter()
        .filter(|result| result.outcome == ActionOutcome::Done)
        .fold(0_u64, |count, _| count.saturating_add(1))
} // End of fn count_done.

/// The items this run sent to the Recycle Bin.
fn recycled_records(
    confirmed: &ConfirmedPlan,
    summary: &ExecutionSummary,
    started_at: FileTime,
    finished_at: FileTime,
) -> Vec<RecycledRecord> {
    summary
        .results
        .iter()
        .filter(|result| result.outcome == ActionOutcome::Done)
        .filter_map(|result| confirmed.plan().item(result.item))
        .filter(|item| item.action == PlanAction::Recycle)
        .map(|item| RecycledRecord {
            path: item.path.clone(),
            started_at,
            finished_at,
        })
        .collect()
} // End of fn recycled_records.

/// The view of a finished run.
fn execution_view(
    text: &GuiText,
    confirmed: &ConfirmedPlan,
    summary: &ExecutionSummary,
) -> ExecutionView {
    let done: u32 = u32::try_from(count_done(summary)).unwrap_or(u32::MAX);
    let skipped: Vec<SkipView> = summary
        .results
        .iter()
        .filter_map(|result| result_skip(text, confirmed, result))
        .collect();

    ExecutionView {
        dry_run: false,
        done,
        freed_bytes: freed_bytes(&summary.measurements),
        skipped,
        notes: run_notes(text, summary),
    }
} // End of fn execution_view.

/// The skip line of a result that was not done.
fn result_skip(
    text: &GuiText,
    confirmed: &ConfirmedPlan,
    result: &ActionResult,
) -> Option<SkipView> {
    let reason: Message = match &result.outcome {
        ActionOutcome::Done => return None,
        ActionOutcome::Skipped { reason } => reason.to_message(),
        ActionOutcome::Failed { error } => error.clone(),
    }; // End of match outcome.
    let path: String = confirmed
        .plan()
        .item(result.item)
        .map_or_else(String::new, |item| item.path.display().to_string());

    Some(SkipView {
        path,
        reason: render_text(text, &reason),
    })
} // End of fn result_skip.

/// Free space gained over every touched volume; `None` when any volume was not measured after.
fn freed_bytes(measurements: &[VolumeMeasurement]) -> Option<u64> {
    measurements.iter().try_fold(0_u64, |total, measurement| {
        let after = measurement.after.as_ref()?;
        let gained: u64 = after
            .free_bytes
            .saturating_sub(measurement.before.free_bytes);

        Some(total.saturating_add(gained))
    })
} // End of fn freed_bytes.

/// The run's notes: bytes held until purge first, then each limitation.
fn run_notes(text: &GuiText, summary: &ExecutionSummary) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    let is_holding = summary.held_until_purge_bytes > 0;

    if is_holding {
        let message = Message::new("quarantine-frees-nothing-until-purge");

        notes.push(render_text(text, &message));
    } // End of if is_holding.

    for limitation in &summary.limitations {
        notes.push(render_text(text, limitation.what()));
    } // End of for limitation.

    notes
} // End of fn run_notes.

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::commands::session::test_rig::{Rig, write};

    /// The index of the item at `path`.
    #[expect(
        clippy::unwrap_used,
        reason = "a fixture helper stops the test on a missing item"
    )]
    fn index_of(view: &PlanView, path: &std::path::Path) -> u32 {
        let shown: String = path.display().to_string();

        view.items
            .iter()
            .find(|item| item.path == shown)
            .unwrap()
            .index
    } // End of fn index_of.

    #[test]
    fn execute_refuses_an_unknown_plan_id() {
        let rig = Rig::new("gui-plan-unknown-id");
        let kept = rig.temp().join("old.tmp");

        write(&kept, "old bytes");

        let hash: String = "0".repeat(64);
        let refused = execute_plan(&rig.state, "plan-invented", &hash, &[0], false).unwrap_err();

        assert_eq!(refused.message_id, PLAN_UNKNOWN_ID);
        assert!(kept.exists());
    } // End of fn execute_refuses_an_unknown_plan_id.

    #[test]
    fn execute_refuses_a_wrong_or_malformed_hash() {
        let rig = Rig::new("gui-plan-wrong-hash");
        let kept = rig.temp().join("old.tmp");

        write(&kept, "old bytes");

        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let index: u32 = index_of(&view, &kept);
        let wrong: String = "0".repeat(64);
        let mismatch =
            execute_plan(&rig.state, &view.plan_id, &wrong, &[index], false).unwrap_err();
        let malformed =
            execute_plan(&rig.state, &view.plan_id, "not-a-hash", &[index], false).unwrap_err();

        assert_eq!(mismatch.message_id, "plan-error-hash-mismatch");
        assert_eq!(malformed.message_id, "plan-error-bad-hash-text");
        assert!(kept.exists());
        assert!(!rig.history_path().exists());
    } // End of fn execute_refuses_a_wrong_or_malformed_hash.

    #[test]
    fn dry_run_changes_nothing_and_keeps_the_plan_pending() {
        let rig = Rig::new("gui-plan-dry-run");
        let kept = rig.temp().join("old.tmp");

        write(&kept, "old bytes");

        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let index: u32 = index_of(&view, &kept);
        let preview =
            execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], true).unwrap();

        assert!(preview.dry_run);
        assert_eq!(preview.done, 1);
        assert_eq!(preview.freed_bytes, None);
        assert!(kept.exists());
        assert!(!rig.history_path().exists());

        // The same id still runs afterwards: the dry run did not consume it.
        let run =
            execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], false).unwrap();

        assert!(!run.dry_run);
        assert_eq!(run.done, 1, "{run:?}");
        assert!(!kept.exists());
    } // End of fn dry_run_changes_nothing_and_keeps_the_plan_pending.

    #[test]
    fn review_items_are_never_preselected_and_safe_ones_are() {
        let rig = Rig::new("gui-plan-review");
        let temp_file = rig.temp().join("old.tmp");
        let download = rig.downloads().join("setup.zip");

        // Large enough to have clusters of its own, so the quarantine note has bytes to name.
        write(&temp_file, &"x".repeat(65_536));
        write(&download, "an old download");

        let view = build_plan(
            &rig.state,
            &["win.user-temp".to_owned(), "downloads.old".to_owned()],
        )
        .unwrap();
        let review = view
            .items
            .iter()
            .find(|item| item.path == download.display().to_string())
            .unwrap();
        let safe = view
            .items
            .iter()
            .find(|item| item.path == temp_file.display().to_string())
            .unwrap();

        assert_eq!(review.risk, "review");
        assert!(!review.selected);
        assert_eq!(safe.risk, "safe");
        assert!(safe.selected);
        assert_eq!(view.selected_bytes, safe.bytes);
        assert!(
            !view.notes.is_empty(),
            "the same-disk quarantine note is shown"
        );
    } // End of fn review_items_are_never_preselected_and_safe_ones_are.

    #[test]
    fn a_deselected_item_is_left_untouched_and_the_run_is_measured() {
        let rig = Rig::new("gui-plan-deselected");
        let chosen = rig.temp().join("chosen.tmp");
        let left = rig.temp().join("left.tmp");

        write(&chosen, "chosen bytes");
        write(&left, "left bytes");

        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let index: u32 = index_of(&view, &chosen);

        execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], true).unwrap();

        let run =
            execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], false).unwrap();

        assert_eq!(run.done, 1, "{run:?}");
        assert!(
            run.freed_bytes.is_some(),
            "free space measured before and after"
        );
        assert!(!chosen.exists());
        assert!(left.exists());
        assert!(rig.history_path().exists());

        // An executed plan id is gone: it cannot run twice.
        let again =
            execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], false).unwrap_err();

        assert_eq!(again.message_id, PLAN_UNKNOWN_ID);
    } // End of fn a_deselected_item_is_left_untouched_and_the_run_is_measured.

    #[test]
    fn an_empty_selection_and_an_unknown_rule_are_refused() {
        let rig = Rig::new("gui-plan-empty");
        let kept = rig.temp().join("old.tmp");

        write(&kept, "old bytes");

        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let empty =
            execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[], false).unwrap_err();
        let unknown = build_plan(&rig.state, &["no.such.rule".to_owned()]).unwrap_err();

        assert_eq!(empty.message_id, NOTHING_SELECTED_ID);
        assert_eq!(unknown.message_id, UNKNOWN_RULE_ID);
        assert!(kept.exists());
    } // End of fn an_empty_selection_and_an_unknown_rule_are_refused.

    #[test]
    fn a_real_run_without_a_dry_run_of_that_selection_is_refused() {
        let rig = Rig::new("gui-plan-dry-run-first");
        let first = rig.temp().join("first.tmp");
        let second = rig.temp().join("second.tmp");

        write(&first, "first bytes");
        write(&second, "second bytes");

        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let first_index: u32 = index_of(&view, &first);
        let second_index: u32 = index_of(&view, &second);
        let (id, hash) = (&view.plan_id, &view.plan_hash);
        let no_dry_run = execute_plan(&rig.state, id, hash, &[first_index], false).unwrap_err();

        // A dry run of one item does not cover a run of a different selection.
        execute_plan(&rig.state, id, hash, &[first_index], true).unwrap();

        let other_selection =
            execute_plan(&rig.state, id, hash, &[first_index, second_index], false).unwrap_err();

        assert_eq!(no_dry_run.message_id, DRY_RUN_FIRST_ID);
        assert_eq!(other_selection.message_id, DRY_RUN_FIRST_ID);
        assert!(first.exists() && second.exists());
        assert!(!rig.history_path().exists());
    } // End of fn a_real_run_without_a_dry_run_of_that_selection_is_refused.

    #[test]
    fn a_real_run_of_the_dry_run_selection_in_another_order_is_allowed() {
        let rig = Rig::new("gui-plan-dry-run-order");
        let first = rig.temp().join("first.tmp");
        let second = rig.temp().join("second.tmp");

        write(&first, "first bytes");
        write(&second, "second bytes");

        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let first_index: u32 = index_of(&view, &first);
        let second_index: u32 = index_of(&view, &second);
        let (id, hash) = (&view.plan_id, &view.plan_hash);

        execute_plan(&rig.state, id, hash, &[second_index, first_index], true).unwrap();

        let run = execute_plan(&rig.state, id, hash, &[first_index, second_index], false).unwrap();

        assert_eq!(run.done, 2, "{run:?}");
        assert!(!first.exists() && !second.exists());
    } // End of fn a_real_run_of_the_dry_run_selection_in_another_order_is_allowed.
} // End of mod tests.
