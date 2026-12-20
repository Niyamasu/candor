//! `candor undo list|show|restore|recover` (H.1 undo: only Candor's own quarantine, never raw
//! disk recovery) and `candor quarantine purge` (the one way Candor deletes permanently, as a
//! separate choice confirmed by its own purge code).

use std::path::{Path, PathBuf};

use candor_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, FileAuditSink};
use candor_core::cleaning::{ItemId, RuleRef};
use candor_core::execute::VolumeMeasurement;
use candor_core::history::{HistoryKind, HistoryRecord};
use candor_core::quarantine::{
    ConfirmedPurge, IntentItem, ItemState, PurgeHash, PurgePlan, PurgeSummary, QuarantineIo,
    RETENTION_DAYS, RecoveryNote, RecoveryReport, RestoreOutcome, RestoreReport, ResumeCheck,
    RetentionOffer, Session, SessionPhase, SessionState, list_sessions, plan_purge,
    purge as purge_items, restore as restore_items, resume, retention_offers, roll_back,
};
use candor_os::FileIdentityInfo;
use candor_os::{FreeSpace, Limitation, LimitationSeverity, Message, ToMessage};

use super::{CareContext, CareSystem, Finish, emit, open_history, quarantine_io, session_volumes};
use crate::care_args::{
    PurgeArgs, RecoverDirection, SessionArgs, UndoListArgs, UndoRecoverArgs, UndoRestoreArgs,
};
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::scan_text::TextOut;
use crate::text::{line, render, render_value};
use crate::units::{format_bytes, format_date, format_signed_bytes};

/// `candor undo list`: every quarantine session on the searched volumes.
///
/// # Errors
///
/// History, listing and journal errors.
pub fn list(
    args: &UndoListArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let io: QuarantineIo<'_> = quarantine_io(&system);
    let volumes: Vec<PathBuf> = session_volumes(&args.volumes, context.data, &system)?;
    let localizer: &Localizer = context.localizer;
    let mut out = TextOut::default();
    let mut count: usize = 0;

    out.line(&localizer.text("cli-undo-list-title"));

    for volume in &volumes {
        for session in list_sessions(&io, volume)? {
            let state: SessionState = SessionState::load(&io, &session)?;

            out.line(&session_line(&state, localizer));
            count = count.saturating_add(1);

            let is_unfinished = state.is_unfinished();

            if is_unfinished {
                out.line(&line(
                    localizer,
                    "cli-undo-unfinished-hint",
                    &[("session", state.session.id().0.clone())],
                ));
            } // End of if is_unfinished.
        } // End of for session.

        let now = (context.now)();

        for offer in retention_offers(&io, volume, now, RETENTION_DAYS)? {
            out.line(&offer_line(&offer, localizer));
        } // End of for offer.
    } // End of for volume.

    let is_empty = count == 0;

    if is_empty {
        out.line(&localizer.text("cli-undo-none"));
    } // End of if is_empty.

    emit(context.out, &out.into_text())?;
    Ok(Finish::Done)
} // End of fn list.

/// `candor undo show`: one session's items and their state.
///
/// # Errors
///
/// [`CliError::SessionNotFound`], listing and journal errors.
pub fn show(
    args: &SessionArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let io: QuarantineIo<'_> = quarantine_io(&system);
    let session: Session = find_session(&io, args, context, system)?;
    let state: SessionState = SessionState::load(&io, &session)?;
    let localizer: &Localizer = context.localizer;
    let mut out = TextOut::default();

    out.line(&session_line(&state, localizer));
    out.line(&line(
        localizer,
        "cli-undo-show-plan",
        &[
            ("plan", state.intent.plan_id.0.clone()),
            ("hash", state.intent.plan_hash.to_string()),
        ],
    ));

    for intent in &state.intent.items {
        out.line(&item_line(&state, intent, localizer));
    } // End of for intent.

    emit(context.out, &out.into_text())?;
    Ok(Finish::Done)
} // End of fn show.

/// `candor undo restore`: puts items back at their original paths and verifies them
/// (`--dry-run` only lists what would be restored).
///
/// # Errors
///
/// [`CliError::SessionNotFound`], journal, audit and history errors. Per-item refusals are
/// lines of the result, not errors.
pub fn restore(
    args: &UndoRestoreArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let io: QuarantineIo<'_> = quarantine_io(&system);
    let session: Session = find_session(&io, &args.session, context, system)?;
    let state: SessionState = SessionState::load(&io, &session)?;
    let items: Vec<ItemId> = requested_items(&state, args.session.items.as_deref());

    if args.dry_run {
        let preview: String = restore_preview(&state, &items, context.localizer);

        emit(context.out, &preview)?;
        return Ok(Finish::Done);
    } // End of if dry_run.

    let is_empty = items.is_empty();

    if is_empty {
        return Err(CliError::NothingSelected);
    } // End of if is_empty.

    let started_at = (context.now)();
    // Opened and measured before the side effect, so a failure here changes nothing.
    let mut audit: FileAuditSink = FileAuditSink::open(&context.data.audit())?;
    let before: FreeSpace = system.free_space.free_space(session.volume_root())?;
    let report: RestoreReport = restore_items(&io, &session, &items)?;
    let mut limitations: Vec<Limitation> = Vec::new();
    let after: Option<FreeSpace> = read_after(system, &session, &mut limitations);
    let events: Vec<AuditEvent> = report
        .outcomes
        .iter()
        .filter_map(|outcome| restore_event(&state, outcome))
        .collect();

    append_all(&mut audit, events, context, &mut limitations);

    let restored: u64 = count_restored(&report);
    let record = HistoryRecord {
        id: 0,
        kind: HistoryKind::Restore,
        started_at,
        finished_at: (context.now)(),
        plan_hash: Some(state.intent.plan_hash),
        rules: session_rules(&state),
        items_done: restored,
        measurements: vec![VolumeMeasurement { before, after }],
        report_paths: Vec::new(),
        audit_head: audit.head().map(|receipt| receipt.hash),
        limitations,
    };
    let history_id: i64 = open_history(context.data)?.insert(&record)?;
    let text: String = restore_text(&report, history_id, context.localizer);
    let has_refusals = restored < u64::try_from(report.outcomes.len()).unwrap_or(u64::MAX);

    emit(context.out, &text)?;
    Ok(if has_refusals {
        Finish::Problems
    } else {
        Finish::Done
    })
} // End of fn restore.

/// Resume's re-check for items the interrupted run never reached: always "no". Moving a file
/// needs the executor's full checks (in use, exclusions, protected paths, cloud state) against
/// the plan item, which recovery does not have, so those items stay where they are and a new
/// plan can pick them up.
struct LeaveUnreachedInPlace;

impl ResumeCheck for LeaveUnreachedInPlace {
    fn may_move(&self, _item: &IntentItem, _identity: &FileIdentityInfo) -> bool {
        false
    } // End of fn may_move.
} // End of impl ResumeCheck for LeaveUnreachedInPlace.

/// `candor undo recover`: resumes or rolls back a session a crash left unfinished, then
/// records it in the audit log and history with free space before and after.
///
/// # Errors
///
/// [`CliError::SessionNotFound`], journal, audit, free-space and history errors. Per-item
/// failures are lines of the result, not errors.
pub fn recover(
    args: &UndoRecoverArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let io: QuarantineIo<'_> = quarantine_io(&system);
    let session: Session = find_session(&io, &args.session, context, system)?;
    let state: SessionState = SessionState::load(&io, &session)?;
    let is_finished = !state.is_unfinished();

    if is_finished {
        let text: String = line(
            context.localizer,
            "cli-undo-recover-not-needed",
            &[("session", session.id().0.clone())],
        );

        emit(context.out, &text)?;
        return Ok(Finish::Done);
    } // End of if is_finished.

    let started_at = (context.now)();
    // Opened and measured before the side effect, so a failure here changes nothing.
    let mut audit: FileAuditSink = FileAuditSink::open(&context.data.audit())?;
    let before: FreeSpace = system.free_space.free_space(session.volume_root())?;
    let report: RecoveryReport = run_recovery(&io, &session, args.direction)?;
    let mut limitations: Vec<Limitation> = Vec::new();
    let after: Option<FreeSpace> = read_after(system, &session, &mut limitations);
    let events: Vec<AuditEvent> = report
        .notes
        .iter()
        .filter_map(|note| recovery_event(&state, note, args.direction))
        .collect();

    append_all(&mut audit, events, context, &mut limitations);

    let failures: usize = report
        .notes
        .iter()
        .filter(|note| is_recovery_problem(note))
        .count();
    let record = HistoryRecord {
        id: 0,
        kind: HistoryKind::Recovery,
        started_at,
        finished_at: (context.now)(),
        plan_hash: Some(state.intent.plan_hash),
        rules: session_rules(&state),
        items_done: count_recovered(&report),
        measurements: vec![VolumeMeasurement { before, after }],
        report_paths: Vec::new(),
        audit_head: audit.head().map(|receipt| receipt.hash),
        limitations,
    };
    let history_id: i64 = open_history(context.data)?.insert(&record)?;
    let text: String = recovery_text(&report, args.direction, history_id, context.localizer);
    let has_problems = failures > 0;

    emit(context.out, &text)?;
    Ok(if has_problems {
        Finish::Problems
    } else {
        Finish::Done
    })
} // End of fn recover.

/// Runs resume or roll back.
fn run_recovery(
    io: &QuarantineIo<'_>,
    session: &Session,
    direction: RecoverDirection,
) -> Result<RecoveryReport, CliError> {
    let report: RecoveryReport = match direction {
        RecoverDirection::Resume => resume(io, session, &LeaveUnreachedInPlace)?,
        RecoverDirection::RollBack => roll_back(io, session)?,
    }; // End of match direction.

    Ok(report)
} // End of fn run_recovery.

/// True for a note the user must look at (a failed step, a missing item, a partial copy).
fn is_recovery_problem(note: &RecoveryNote) -> bool {
    matches!(
        note,
        RecoveryNote::Failed { .. }
            | RecoveryNote::Missing { .. }
            | RecoveryNote::PartialCopyLeft { .. }
    )
} // End of fn is_recovery_problem.

/// Items whose place recovery changed (moved in, put back or purged).
fn count_recovered(report: &RecoveryReport) -> u64 {
    let changed: usize = report
        .notes
        .iter()
        .filter(|note| {
            matches!(
                note,
                RecoveryNote::Moved(_) | RecoveryNote::Restored(_) | RecoveryNote::Purged(_)
            )
        })
        .count();

    u64::try_from(changed).unwrap_or(u64::MAX)
} // End of fn count_recovered.

/// The audit event of one recovery note: a change or a failed step. Notes that changed
/// nothing (left in place, kept in store, missing, partial copy) are shown, not audited.
fn recovery_event(
    state: &SessionState,
    note: &RecoveryNote,
    direction: RecoverDirection,
) -> Option<AuditEvent> {
    let failed_action: AuditAction = match direction {
        RecoverDirection::Resume => AuditAction::Quarantine,
        RecoverDirection::RollBack => AuditAction::Restore,
    }; // End of match direction.
    let (item, action, outcome): (ItemId, AuditAction, AuditOutcome) = match note {
        RecoveryNote::Moved(item) => (*item, AuditAction::Quarantine, AuditOutcome::Done),
        RecoveryNote::Restored(item) => (*item, AuditAction::Restore, AuditOutcome::Done),
        RecoveryNote::Purged(item) => (*item, AuditAction::Purge, AuditOutcome::Done),
        RecoveryNote::Failed { item, .. } => (*item, failed_action, AuditOutcome::Failed),
        // A note that changed nothing, or a kind this version lacks, is not audited as done.
        _ => return None,
    }; // End of match note.
    let intent: Option<&IntentItem> = state.intent_item(item);
    let bytes: u64 = state
        .items
        .get(&item)
        .and_then(ItemState::stored)
        .map_or(0, |prepared| prepared.stored_bytes());
    let path: PathBuf = intent.map(|found| found.path.clone()).unwrap_or_default();

    Some(AuditEvent {
        action,
        outcome,
        plan_hash: Some(state.intent.plan_hash),
        item: Some(item),
        rule: intent.map(|found| found.rule.clone()),
        path,
        file_key: intent.map(|found| found.file_key),
        bytes,
        command: None,
        code: None,
    })
} // End of fn recovery_event.

/// The result of a recovery: one line per item, the unreached-items note for resume, and
/// the history id.
fn recovery_text(
    report: &RecoveryReport,
    direction: RecoverDirection,
    history_id: i64,
    localizer: &Localizer,
) -> String {
    let mut out = TextOut::default();
    let title_id: &str = match direction {
        RecoverDirection::Resume => "cli-undo-recover-resumed",
        RecoverDirection::RollBack => "cli-undo-recover-rolled-back",
    }; // End of match direction.

    out.line(&line(
        localizer,
        title_id,
        &[("session", report.session.0.clone())],
    ));

    for note in &report.notes {
        out.line(&render(localizer, &note.to_message()));
    } // End of for note.

    let is_resume = direction == RecoverDirection::Resume;

    if is_resume {
        out.line(&localizer.text("cli-undo-recover-unreached"));
    } // End of if is_resume.

    out.heading(&line(
        localizer,
        "cli-clean-run-recorded",
        &[("history", history_id.to_string())],
    ));
    out.into_text()
} // End of fn recovery_text.

/// `candor quarantine purge`: without `--confirm`, shows the purge plan, its warning and its
/// code; with the matching code, deletes those stored items permanently.
///
/// # Errors
///
/// [`CliError::SessionNotFound`], the purge-code mismatch, journal, audit and history errors.
pub fn purge(
    args: &PurgeArgs,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let io: QuarantineIo<'_> = quarantine_io(&system);
    let session: Session = find_session(&io, &args.session, context, system)?;
    let items: Option<Vec<ItemId>> = args
        .session
        .items
        .as_ref()
        .map(|ids| ids.iter().map(|id| ItemId(*id)).collect());
    let plan: PurgePlan = plan_purge(&io, &session, items.as_deref())?;
    let Some(code) = &args.confirm else {
        let text: String = purge_plan_text(&plan, &session, context.localizer);

        emit(context.out, &text)?;
        return Ok(Finish::Done);
    }; // End of let-else code.
    let presented: PurgeHash = code.trim().parse()?;
    let confirmed: ConfirmedPurge = ConfirmedPurge::confirm(plan, &presented)?;
    let state: SessionState = SessionState::load(&io, &session)?;
    let started_at = (context.now)();
    // Opened and measured before the permanent deletion, so a failure here deletes nothing.
    let mut audit: FileAuditSink = FileAuditSink::open(&context.data.audit())?;
    let before: FreeSpace = system.free_space.free_space(session.volume_root())?;
    let summary: PurgeSummary = purge_items(&io, &session, &confirmed)?;
    let mut limitations: Vec<Limitation> = Vec::new();
    let after: Option<FreeSpace> = read_after(system, &session, &mut limitations);
    let events: Vec<AuditEvent> = purge_events(&state, &confirmed, &summary);

    append_all(&mut audit, events, context, &mut limitations);

    let audit_head = audit.head().map(|receipt| receipt.hash);
    let measurement = VolumeMeasurement { before, after };
    let measured: String = measurement.freed_bytes().map_or_else(
        || context.localizer.text("cli-value-unknown"),
        format_signed_bytes,
    );
    let record = HistoryRecord {
        id: 0,
        kind: HistoryKind::Purge,
        started_at,
        finished_at: (context.now)(),
        plan_hash: Some(state.intent.plan_hash),
        rules: session_rules(&state),
        items_done: u64::try_from(summary.purged.len()).unwrap_or(u64::MAX),
        measurements: vec![measurement],
        report_paths: Vec::new(),
        audit_head,
        limitations,
    };
    let history_id: i64 = open_history(context.data)?.insert(&record)?;
    let text: String = purge_summary_text(&summary, &measured, history_id, context.localizer);
    let has_failures = !summary.failed.is_empty();

    emit(context.out, &text)?;
    Ok(if has_failures {
        Finish::Problems
    } else {
        Finish::Done
    })
} // End of fn purge.

/// Finds session `args.session` on the searched volumes.
fn find_session(
    io: &QuarantineIo<'_>,
    args: &SessionArgs,
    context: &CareContext<'_>,
    system: CareSystem<'_>,
) -> Result<Session, CliError> {
    let volumes: Vec<PathBuf> = session_volumes(&args.volumes, context.data, &system)?;

    for volume in &volumes {
        let found: Option<Session> = list_sessions(io, volume)?
            .into_iter()
            .find(|session| session.id().0 == args.session);

        if let Some(session) = found {
            return Ok(session);
        } // End of if let session.
    } // End of for volume.

    Err(CliError::SessionNotFound {
        id: args.session.clone(),
    })
} // End of fn find_session.

/// The `--item` ids, or every item still in the store.
fn requested_items(state: &SessionState, items: Option<&[u32]>) -> Vec<ItemId> {
    match items {
        Some(ids) => ids.iter().map(|id| ItemId(*id)).collect(),
        None => state
            .items
            .iter()
            .filter(|(_, item)| item.stored().is_some())
            .map(|(id, _)| *id)
            .collect(),
    } // End of match items.
} // End of fn requested_items.

/// One session: id, date, volume, item counts and stored bytes.
fn session_line(state: &SessionState, localizer: &Localizer) -> String {
    let mut stored: u64 = 0;
    let mut stored_bytes: u64 = 0;
    let mut restored: u64 = 0;
    let mut purged: u64 = 0;

    for item in state.items.values() {
        match item {
            ItemState::Stored(prepared) => {
                stored = stored.saturating_add(1);
                stored_bytes = stored_bytes.saturating_add(prepared.stored_bytes());
            }
            ItemState::Restored { .. } => restored = restored.saturating_add(1),
            ItemState::Purged => purged = purged.saturating_add(1),
            ItemState::Original
            | ItemState::Moving(_)
            | ItemState::Restoring { .. }
            | ItemState::Purging(_) => {}
        } // End of match item.
    } // End of for item.

    line(
        localizer,
        "cli-undo-session",
        &[
            ("session", state.session.id().0.clone()),
            ("date", date_text(state.intent.at, localizer)),
            ("volume", path_text(state.session.volume_root())),
            ("stored", stored.to_string()),
            ("bytes", format_bytes(stored_bytes)),
            ("restored", restored.to_string()),
            ("purged", purged.to_string()),
            ("phase", localizer.text(phase_id(state.phase))),
        ],
    )
} // End of fn session_line.

/// A retention offer: an old session that still holds items (nothing is deleted here).
fn offer_line(offer: &RetentionOffer, localizer: &Localizer) -> String {
    line(
        localizer,
        "cli-undo-retention-offer",
        &[
            ("session", offer.session.id().0.clone()),
            ("items", offer.items.to_string()),
            ("bytes", format_bytes(offer.bytes)),
            ("days", RETENTION_DAYS.to_string()),
        ],
    )
} // End of fn offer_line.

/// One item of `undo show`.
fn item_line(state: &SessionState, intent: &IntentItem, localizer: &Localizer) -> String {
    let item_state: Option<&ItemState> = state.items.get(&intent.item);
    let bytes: u64 = item_state
        .and_then(ItemState::stored)
        .map_or(0, |prepared| prepared.stored_bytes());
    let state_id: &'static str = item_state.map_or("cli-undo-state-original", state_id);

    line(
        localizer,
        "cli-undo-item",
        &[
            ("item", intent.item.0.to_string()),
            ("state", localizer.text(state_id)),
            ("bytes", format_bytes(bytes)),
            ("path", path_text(&intent.path)),
        ],
    )
} // End of fn item_line.

/// What `undo restore --dry-run` would do.
fn restore_preview(state: &SessionState, items: &[ItemId], localizer: &Localizer) -> String {
    let mut out = TextOut::default();

    out.line(&line(
        localizer,
        "cli-undo-restore-preview",
        &[("session", state.session.id().0.clone())],
    ));

    for item in items {
        let target: Option<&IntentItem> = state.intent_item(*item);
        let is_stored = state
            .items
            .get(item)
            .is_some_and(|item_state| item_state.stored().is_some());
        let id: &'static str = if is_stored {
            "cli-undo-restore-would"
        } else {
            "cli-undo-restore-would-not"
        }; // End of if is_stored.
        let path: String = target
            .map(|intent| path_text(&intent.path))
            .unwrap_or_default();

        out.line(&line(
            localizer,
            id,
            &[("item", item.0.to_string()), ("path", path)],
        ));
    } // End of for item.

    out.heading(&localizer.text("cli-clean-preview-nothing-changed"));
    out.into_text()
} // End of fn restore_preview.

/// The result of a restore.
fn restore_text(report: &RestoreReport, history_id: i64, localizer: &Localizer) -> String {
    let mut out = TextOut::default();

    for outcome in &report.outcomes {
        match outcome {
            RestoreOutcome::Restored(done) => {
                out.line(&line(
                    localizer,
                    "cli-undo-restored",
                    &[
                        ("item", done.item.0.to_string()),
                        ("path", path_text(&done.target)),
                    ],
                ));

                if let Some(reason) = done.security_reason() {
                    out.line(&render(localizer, &reason));
                } // End of if let reason.
            }
            RestoreOutcome::Refused { item, error } => {
                out.line(&line(
                    localizer,
                    "cli-undo-refused",
                    &[
                        ("item", item.0.to_string()),
                        ("reason", render_value(localizer, error)),
                    ],
                ));
            }
            // A future outcome kind is shown as not restored rather than hidden.
            _ => out.line(&localizer.text("cli-undo-outcome-unknown")),
        } // End of match outcome.
    } // End of for outcome.

    out.heading(&line(
        localizer,
        "cli-clean-run-recorded",
        &[("history", history_id.to_string())],
    ));
    out.into_text()
} // End of fn restore_text.

/// The purge plan: every line, the total, the warning and the purge code.
fn purge_plan_text(plan: &PurgePlan, session: &Session, localizer: &Localizer) -> String {
    let mut out = TextOut::default();

    out.line(&line(
        localizer,
        "cli-purge-title",
        &[("session", session.id().0.clone())],
    ));

    for purge_line in &plan.lines {
        out.line(&line(
            localizer,
            "cli-purge-line",
            &[
                ("item", purge_line.item.0.to_string()),
                ("bytes", format_bytes(purge_line.bytes)),
                ("path", path_text(&purge_line.original_path)),
            ],
        ));
    } // End of for purge_line.

    out.line(&line(
        localizer,
        "cli-purge-total",
        &[("bytes", format_bytes(plan.total_bytes))],
    ));
    out.heading(&render(localizer, &plan.warning()));
    out.line(&line(
        localizer,
        "cli-purge-next",
        &[
            ("session", session.id().0.clone()),
            ("hash", plan.hash.to_string()),
        ],
    ));
    out.into_text()
} // End of fn purge_plan_text.

/// The result of a purge.
fn purge_summary_text(
    summary: &PurgeSummary,
    measured: &str,
    history_id: i64,
    localizer: &Localizer,
) -> String {
    let mut out = TextOut::default();

    out.line(&line(
        localizer,
        "cli-purge-done",
        &[
            ("items", summary.purged.len().to_string()),
            ("planned", format_bytes(summary.planned_bytes_freed)),
            ("measured", measured.to_owned()),
        ],
    ));

    for (item, error) in &summary.failed {
        out.line(&line(
            localizer,
            "cli-purge-failed",
            &[
                ("item", item.0.to_string()),
                ("reason", render_value(localizer, error)),
            ],
        ));
    } // End of for failed.

    out.heading(&line(
        localizer,
        "cli-clean-run-recorded",
        &[("history", history_id.to_string())],
    ));
    out.into_text()
} // End of fn purge_summary_text.

/// The audit events of a purge: one per confirmed line, done or failed.
fn purge_events(
    state: &SessionState,
    confirmed: &ConfirmedPurge,
    summary: &PurgeSummary,
) -> Vec<AuditEvent> {
    let mut events: Vec<AuditEvent> = Vec::with_capacity(confirmed.plan().lines.len());

    for purge_line in &confirmed.plan().lines {
        let is_purged = summary.purged.contains(&purge_line.item);
        let outcome: AuditOutcome = if is_purged {
            AuditOutcome::Done
        } else {
            AuditOutcome::Failed
        }; // End of if is_purged.
        let intent: Option<&IntentItem> = state.intent_item(purge_line.item);

        events.push(AuditEvent {
            action: AuditAction::Purge,
            outcome,
            plan_hash: Some(state.intent.plan_hash),
            item: Some(purge_line.item),
            rule: intent.map(|item| item.rule.clone()),
            path: purge_line.original_path.clone(),
            file_key: intent.map(|item| item.file_key),
            bytes: purge_line.bytes,
            command: None,
            code: None,
        });
    } // End of for purge_line.

    events
} // End of fn purge_events.

/// Free space after a restore or purge; a failed reading becomes a Limitation, since the
/// side effect already happened and must still be recorded.
fn read_after(
    system: CareSystem<'_>,
    session: &Session,
    limitations: &mut Vec<Limitation>,
) -> Option<FreeSpace> {
    match system.free_space.free_space(session.volume_root()) {
        Ok(after) => Some(after),
        Err(error) => {
            let volume: String = session.volume_root().display().to_string();
            let what =
                Message::new("execute-limitation-after-free-space").with_arg("volume", volume);

            limitations.push(Limitation::new(
                what,
                error.to_message(),
                LimitationSeverity::Partial,
            ));
            None
        }
    } // End of match free_space.
} // End of fn read_after.

/// Appends every event; the first refused append stops the rest and becomes a Limitation, so
/// the history record of the side effect is still written.
fn append_all(
    audit: &mut FileAuditSink,
    events: Vec<AuditEvent>,
    context: &CareContext<'_>,
    limitations: &mut Vec<Limitation>,
) {
    for event in events {
        if let Err(error) = audit.append(event, (context.now)()) {
            let what = Message::new("cli-limitation-audit-not-written");

            limitations.push(Limitation::new(
                what,
                error.to_message(),
                LimitationSeverity::Partial,
            ));
            break;
        } // End of if let Err append.
    } // End of for event.
} // End of fn append_all.

/// The audit event of one restore outcome (`None` for an outcome kind this version lacks).
fn restore_event(state: &SessionState, outcome: &RestoreOutcome) -> Option<AuditEvent> {
    let (item, outcome_kind, target): (ItemId, AuditOutcome, Option<PathBuf>) = match outcome {
        RestoreOutcome::Restored(done) => {
            (done.item, AuditOutcome::Done, Some(done.target.clone()))
        }
        RestoreOutcome::Refused { item, .. } => (*item, AuditOutcome::Failed, None),
        // A future outcome kind names no item this version knows; it is not audited as done.
        _ => return None,
    }; // End of match outcome.
    let intent: Option<&IntentItem> = state.intent_item(item);
    let bytes: u64 = state
        .items
        .get(&item)
        .and_then(ItemState::stored)
        .map_or(0, |prepared| prepared.stored_bytes());
    let path: PathBuf = target
        .or_else(|| intent.map(|found| found.path.clone()))
        .unwrap_or_default();

    Some(AuditEvent {
        action: AuditAction::Restore,
        outcome: outcome_kind,
        plan_hash: Some(state.intent.plan_hash),
        item: Some(item),
        rule: intent.map(|found| found.rule.clone()),
        path,
        file_key: intent.map(|found| found.file_key),
        bytes,
        command: None,
        code: None,
    })
} // End of fn restore_event.

/// How many items came back.
fn count_restored(report: &RestoreReport) -> u64 {
    report
        .outcomes
        .iter()
        .filter(|outcome| matches!(outcome, RestoreOutcome::Restored(_)))
        .fold(0_u64, |count, _| count.saturating_add(1))
} // End of fn count_restored.

/// The distinct rules of a session's items.
fn session_rules(state: &SessionState) -> Vec<RuleRef> {
    let mut rules: Vec<RuleRef> = Vec::new();

    for item in &state.intent.items {
        let is_new = !rules.contains(&item.rule);

        if is_new {
            rules.push(item.rule.clone());
        } // End of if is_new.
    } // End of for item.

    rules
} // End of fn session_rules.

/// The message id of an item state.
fn state_id(state: &ItemState) -> &'static str {
    match state {
        ItemState::Original => "cli-undo-state-original",
        ItemState::Moving(_) => "cli-undo-state-moving",
        ItemState::Stored(_) => "cli-undo-state-stored",
        ItemState::Restoring { .. } => "cli-undo-state-restoring",
        ItemState::Purging(_) => "cli-undo-state-purging",
        ItemState::Restored { .. } => "cli-undo-state-restored",
        ItemState::Purged => "cli-undo-state-purged",
    } // End of match state.
} // End of fn state_id.

/// The message id of a session phase.
fn phase_id(phase: SessionPhase) -> &'static str {
    match phase {
        SessionPhase::Open => "cli-undo-phase-open",
        SessionPhase::Committed => "cli-undo-phase-committed",
        SessionPhase::RolledBack => "cli-undo-phase-rolled-back",
    } // End of match phase.
} // End of fn phase_id.

/// A date, or "unknown".
fn date_text(time: candor_os::FileTime, localizer: &Localizer) -> String {
    format_date(time).unwrap_or_else(|| localizer.text("cli-value-unknown"))
} // End of fn date_text.

/// A path as display text.
fn path_text(path: &Path) -> String {
    path.display().to_string()
} // End of fn path_text.
