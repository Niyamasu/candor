//! The Undo page: what Candor itself removed, restored on request. Separate from the Recover
//! page (PLAN.md H.1): it reads Candor's quarantine journals and the Recycle Bin entries this
//! session sent there, never raw disks.
//!
//! Quarantined items come back through the core's journaled restore (verified, audited and
//! recorded in history with free space before and after); Recycle Bin entries through the
//! shell's own restore verb.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use candor_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, FileAuditSink};
use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::cleaning::{ItemId, RuleRef};
use candor_core::execute::VolumeMeasurement;
use candor_core::history::{HistoryFilter, HistoryKind, HistoryRecord, HistoryStore};
use candor_core::quarantine::{
    IntentItem, ItemState, Prepared, QuarantineIo, RestoreOutcome, RestoreReport, Session,
    SessionId, SessionState, list_sessions, restore,
};
use candor_core::recovery::recycle::{RecycleScan, recycle_candidates};
use candor_core::recovery::{CandidateData, RecoveryCandidate};
use candor_os::cleaning::KnownFolder;
use candor_os::{
    CancelToken, FileTime, FreeSpace, Limitation, LimitationSeverity, Message, OsOperation,
    RecycleBinEntry, RecycleBinListing, ToMessage,
};
use serde::Serialize;

use crate::commands::session::{
    AUDIT_DIR, ActionServices, HISTORY_FILE, RecycledRecord, UndoTarget, core_error, data_path,
    ensure_dir, io_error, quarantine_io, render_text, rfc3339, run_blocking, volume_root_of,
};
use crate::error::GuiError;
use crate::state::{GuiState, lock};
use crate::text::GuiText;

/// The message id of an entry id the last listing did not show.
pub const UNKNOWN_ENTRY_ID: &str = "gui-error-undo-unknown-entry";
/// The message id of the limitation recorded when the audit log refused a restore record.
pub const AUDIT_NOT_WRITTEN_ID: &str = "gui-limitation-audit-not-written";
/// The `location` of a quarantined entry.
pub const LOCATION_QUARANTINE: &str = "quarantine";
/// The `location` of a Recycle Bin entry.
pub const LOCATION_RECYCLE_BIN: &str = "recycle-bin";
/// How far a Recycle Bin deletion time may fall outside a run's start and end (100 ns ticks):
/// the shell stamps the entry, so allow two seconds of clock reading difference.
const DELETION_SLACK_TICKS: u64 = 20_000_000;

/// One entry Candor removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoEntryView {
    /// The entry id (valid until the next listing).
    pub entry_id: String,
    /// The original path, for display.
    pub original_path: String,
    /// The bytes.
    pub bytes: u64,
    /// When it was removed (UTC, RFC 3339).
    pub removed_at: String,
    /// `quarantine` or `recycle-bin`.
    pub location: String,
} // End of struct UndoEntryView.

/// The outcome of a restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreView {
    /// Entries restored.
    pub restored: u32,
    /// Rendered failures, one per entry not restored.
    pub failed: Vec<String>,
} // End of struct RestoreView.

/// Lists what Candor removed and can put back.
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn undo_list(app: tauri::AppHandle) -> Result<Vec<UndoEntryView>, GuiError> {
    run_blocking(app, list_undo).await
} // End of fn undo_list.

/// Restores the named entries to their original paths.
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn undo_restore(
    app: tauri::AppHandle,
    entry_ids: Vec<String>,
) -> Result<RestoreView, GuiError> {
    run_blocking(app, move |state| restore_entries(state, &entry_ids)).await
} // End of fn undo_restore.

/// The quarantined items still in their stores, then the Recycle Bin entries this session
/// made; the listing is kept so `restore_entries` acts only on what was shown.
///
/// # Errors
///
/// [`GuiError`]: unavailable services, history, journal or Recycle Bin listing errors.
pub fn list_undo(state: &GuiState) -> Result<Vec<UndoEntryView>, GuiError> {
    let text: &GuiText = &state.text;
    let mut session = lock(&state.actions);
    let services: &ActionServices = session.services_or(text)?;
    let mut found: Vec<(UndoTarget, UndoEntryView)> = quarantined_entries(state, services)?;

    found.extend(recycled_entries(text, services, &session.recycled)?);

    let mut targets: Vec<UndoTarget> = Vec::with_capacity(found.len());
    let mut views: Vec<UndoEntryView> = Vec::with_capacity(found.len());

    for (index, (target, mut view)) in found.into_iter().enumerate() {
        view.entry_id = format!("u{index}");
        targets.push(target);
        views.push(view);
    } // End of for target.

    session.undo_targets = targets;
    Ok(views)
} // End of fn list_undo.

/// Restores the named entries of the last listing. Every id is checked before anything moves.
///
/// # Errors
///
/// [`GuiError`] `gui-error-undo-unknown-entry` for an id the last listing did not show;
/// journal, audit, free-space and history errors. Per-item refusals are lines of `failed`.
pub fn restore_entries(state: &GuiState, entry_ids: &[String]) -> Result<RestoreView, GuiError> {
    let text: &GuiText = &state.text;
    let session = lock(&state.actions);
    let services: &ActionServices = session.services_or(text)?;
    let targets: Vec<UndoTarget> = requested_targets(text, &session.undo_targets, entry_ids)?;
    let mut view = RestoreView {
        restored: 0,
        failed: Vec::new(),
    };

    for group in quarantine_groups(&targets) {
        restore_quarantine_group(state, services, &group, &mut view)?;
    } // End of for group.

    for target in &targets {
        if let UndoTarget::RecycleBin {
            entry,
            original,
            deleted_at,
        } = target
        {
            restore_recycled(text, services, (entry, original, *deleted_at), &mut view);
        } // End of if let RecycleBin.
    } // End of for target.

    Ok(view)
} // End of fn restore_entries.

/// The items of one quarantine session to restore.
#[derive(Debug, Clone, PartialEq, Eq)]
struct QuarantineGroup {
    /// The store's volume root.
    volume: PathBuf,
    /// The session.
    session: SessionId,
    /// The items, in request order.
    items: Vec<ItemId>,
} // End of struct QuarantineGroup.

/// The views of every stored item of every session on the store volumes.
fn quarantined_entries(
    state: &GuiState,
    services: &ActionServices,
) -> Result<Vec<(UndoTarget, UndoEntryView)>, GuiError> {
    let text: &GuiText = &state.text;
    let io: QuarantineIo<'_> = quarantine_io(services, state.volume.as_ref());
    let mut found: Vec<(UndoTarget, UndoEntryView)> = Vec::new();

    for volume in store_volumes(state, services)? {
        let sessions: Vec<Session> =
            list_sessions(&io, &volume).map_err(|error| core_error(text, error))?;

        for session in sessions {
            let loaded: SessionState =
                SessionState::load(&io, &session).map_err(|error| core_error(text, error))?;

            found.extend(stored_entries(&volume, &loaded));
        } // End of for session.
    } // End of for volume.

    Ok(found)
} // End of fn quarantined_entries.

/// The stored items of one session.
fn stored_entries(volume: &Path, state: &SessionState) -> Vec<(UndoTarget, UndoEntryView)> {
    state
        .items
        .iter()
        .filter_map(|(item, item_state)| item_state.stored().map(|prepared| (*item, prepared)))
        .map(|(item, prepared)| stored_entry(volume, state.session.id(), item, prepared))
        .collect()
} // End of fn stored_entries.

/// The target and view of one stored item.
fn stored_entry(
    volume: &Path,
    session: &SessionId,
    item: ItemId,
    prepared: &Prepared,
) -> (UndoTarget, UndoEntryView) {
    let target = UndoTarget::Quarantine {
        volume: volume.to_path_buf(),
        session: session.clone(),
        item,
    };
    let view = UndoEntryView {
        entry_id: String::new(),
        original_path: prepared.entry.original_path.display().to_string(),
        bytes: prepared.stored_bytes(),
        removed_at: rfc3339(prepared.entry.quarantined_at),
        location: LOCATION_QUARANTINE.to_owned(),
    };

    (target, view)
} // End of fn stored_entry.

/// The volumes to search for quarantine sessions: the default store volume and those of past
/// cleanups, each once (any spelling).
fn store_volumes(state: &GuiState, services: &ActionServices) -> Result<Vec<PathBuf>, GuiError> {
    let text: &GuiText = &state.text;
    let mut candidates: Vec<PathBuf> = vec![default_store_volume(text, services)?];

    for record in cleanup_records(state)? {
        for measurement in &record.measurements {
            candidates.push(measurement.before.volume_root.clone());
        } // End of for measurement.
    } // End of for record.

    let mut seen: BTreeSet<ComparablePath> = BTreeSet::new();
    let mut volumes: Vec<PathBuf> = Vec::with_capacity(candidates.len());

    for volume in candidates {
        let is_new = seen.insert(ComparablePath::new(&volume));

        if is_new {
            volumes.push(volume);
        } // End of if is_new.
    } // End of for volume.

    Ok(volumes)
} // End of fn store_volumes.

/// The override of `services`, else the volume of the user's local application data.
fn default_store_volume(text: &GuiText, services: &ActionServices) -> Result<PathBuf, GuiError> {
    if let Some(volume) = &services.quarantine_volume {
        return Ok(volume.clone());
    } // End of if let volume.

    let local: PathBuf = services
        .folders
        .path(KnownFolder::LocalAppData)
        .map_err(|error| core_error(text, error))?;

    Ok(volume_root_of(&local))
} // End of fn default_store_volume.

/// The cleanup records of history (none when the database does not exist; a read never
/// creates it).
fn cleanup_records(state: &GuiState) -> Result<Vec<HistoryRecord>, GuiError> {
    let text: &GuiText = &state.text;
    let path: PathBuf = data_path(state, HISTORY_FILE);
    let exists: bool = path
        .try_exists()
        .map_err(|source| io_error(text, OsOperation::ProbePath, &path, source))?;

    if !exists {
        return Ok(Vec::new());
    } // End of if not exists.

    let filter = HistoryFilter {
        kind: Some(HistoryKind::Cleanup),
        ..HistoryFilter::default()
    };
    let store: HistoryStore = HistoryStore::open(&path).map_err(|error| core_error(text, error))?;

    store.list(&filter).map_err(|error| core_error(text, error))
} // End of fn cleanup_records.

/// The Recycle Bin entries whose original path and deletion time match an item this session
/// recycled (nothing is listed when it recycled nothing).
fn recycled_entries(
    text: &GuiText,
    services: &ActionServices,
    recycled: &[RecycledRecord],
) -> Result<Vec<(UndoTarget, UndoEntryView)>, GuiError> {
    if recycled.is_empty() {
        return Ok(Vec::new());
    } // End of if recycled is empty.

    let listing: RecycleBinListing = services
        .recycle_reader
        .list(&CancelToken::new())
        .map_err(|error| core_error(text, error))?;
    let scan: RecycleScan = recycle_candidates(&listing);

    Ok(scan
        .candidates
        .iter()
        .filter_map(|candidate| recycled_entry(&listing, recycled, candidate))
        .collect())
} // End of fn recycled_entries.

/// The target and view of one bin candidate Candor recycled, if it is one.
fn recycled_entry(
    listing: &RecycleBinListing,
    recycled: &[RecycledRecord],
    candidate: &RecoveryCandidate,
) -> Option<(UndoTarget, UndoEntryView)> {
    let CandidateData::RecycleBinFile { data_path } = &candidate.data else {
        return None;
    }; // End of let-else data_path.

    let original: PathBuf = PathBuf::from(candidate.path.as_ref()?.to_os_string());
    let deleted_at: FileTime = candidate.times.deleted?;
    let was_recycled_here = recycled
        .iter()
        .any(|record| is_same_recycle(record, &original, deleted_at));

    if !was_recycled_here {
        return None;
    } // End of if not was_recycled_here.

    let entry: &RecycleBinEntry = listing
        .entries
        .iter()
        .find(|entry| entry.data_path.as_deref() == Some(data_path.as_path()))?;
    let view = UndoEntryView {
        entry_id: String::new(),
        original_path: original.display().to_string(),
        bytes: candidate.size,
        removed_at: rfc3339(deleted_at),
        location: LOCATION_RECYCLE_BIN.to_owned(),
    };
    let target = UndoTarget::RecycleBin {
        entry: entry.clone(),
        original,
        deleted_at,
    };

    Some((target, view))
} // End of fn recycled_entry.

/// Whether a bin entry for `original` deleted at `deleted_at` is the item of `record`.
fn is_same_recycle(record: &RecycledRecord, original: &Path, deleted_at: FileTime) -> bool {
    let is_same_path = ComparablePath::new(&record.path) == ComparablePath::new(original);
    let earliest: u64 = record.started_at.0.saturating_sub(DELETION_SLACK_TICKS);
    let latest: u64 = record.finished_at.0.saturating_add(DELETION_SLACK_TICKS);
    let is_in_run = (earliest..=latest).contains(&deleted_at.0);

    is_same_path && is_in_run
} // End of fn is_same_recycle.

/// The listed targets of `entry_ids`; the first id the listing did not show refuses all.
fn requested_targets(
    text: &GuiText,
    listed: &[UndoTarget],
    entry_ids: &[String],
) -> Result<Vec<UndoTarget>, GuiError> {
    let mut targets: Vec<UndoTarget> = Vec::with_capacity(entry_ids.len());

    for id in entry_ids {
        let target: &UndoTarget = listed_target(listed, id).ok_or_else(|| {
            let message = Message::new(UNKNOWN_ENTRY_ID).with_arg("id", id.clone());

            GuiError::from_message(text, &message)
        })?;
        let is_new = !targets.contains(target);

        if is_new {
            targets.push(target.clone());
        } // End of if is_new.
    } // End of for id.

    Ok(targets)
} // End of fn requested_targets.

/// The target of `id` (`u<position>`) in the last listing.
fn listed_target<'a>(listed: &'a [UndoTarget], id: &str) -> Option<&'a UndoTarget> {
    let position: usize = id.strip_prefix('u')?.parse().ok()?;

    listed.get(position)
} // End of fn listed_target.

/// The quarantine targets grouped by store volume and session, in request order.
fn quarantine_groups(targets: &[UndoTarget]) -> Vec<QuarantineGroup> {
    let mut groups: Vec<QuarantineGroup> = Vec::new();

    for target in targets {
        let UndoTarget::Quarantine {
            volume,
            session,
            item,
        } = target
        else {
            continue;
        }; // End of let-else Quarantine.

        let existing: Option<&mut QuarantineGroup> = groups
            .iter_mut()
            .find(|group| group.volume == *volume && group.session == *session);

        match existing {
            Some(group) => group.items.push(*item),
            None => groups.push(QuarantineGroup {
                volume: volume.clone(),
                session: session.clone(),
                items: vec![*item],
            }),
        } // End of match existing.
    } // End of for target.

    groups
} // End of fn quarantine_groups.

/// Restores one session's items, audits each outcome and records the restore in history with
/// free space before and after.
fn restore_quarantine_group(
    state: &GuiState,
    services: &ActionServices,
    group: &QuarantineGroup,
    view: &mut RestoreView,
) -> Result<(), GuiError> {
    let text: &GuiText = &state.text;
    let io: QuarantineIo<'_> = quarantine_io(services, state.volume.as_ref());
    let session: Session = Session::new(&group.volume, group.session.clone())
        .map_err(|error| core_error(text, error))?;
    let loaded: SessionState =
        SessionState::load(&io, &session).map_err(|error| core_error(text, error))?;
    let started_at: FileTime = (services.clock)();

    ensure_dir(text, state.data.dir())?;

    // Opened and measured before the side effect, so a failure here changes nothing.
    let mut audit: FileAuditSink = FileAuditSink::open(&data_path(state, AUDIT_DIR))
        .map_err(|error| core_error(text, error))?;
    let before: FreeSpace = services
        .free_space
        .free_space(&group.volume)
        .map_err(|error| core_error(text, error))?;
    let report: RestoreReport =
        restore(&io, &session, &group.items).map_err(|error| core_error(text, error))?;
    let after: Option<FreeSpace> = services.free_space.free_space(&group.volume).ok();
    let mut limitations: Vec<Limitation> = Vec::new();

    append_restore_events(services, &mut audit, &loaded, &report, &mut limitations);
    tally_restore(text, &report, view);

    let record = HistoryRecord {
        id: 0,
        kind: HistoryKind::Restore,
        started_at,
        finished_at: (services.clock)(),
        plan_hash: Some(loaded.intent.plan_hash),
        rules: session_rules(&loaded),
        items_done: count_restored(&report),
        measurements: vec![VolumeMeasurement { before, after }],
        report_paths: Vec::new(),
        audit_head: audit.head().map(|receipt| receipt.hash),
        limitations,
    };
    let mut history: HistoryStore = HistoryStore::open(&data_path(state, HISTORY_FILE))
        .map_err(|error| core_error(text, error))?;

    history
        .insert(&record)
        .map(|_| ())
        .map_err(|error| core_error(text, error))
} // End of fn restore_quarantine_group.

/// Appends one audit event per outcome; the first refused append becomes a limitation.
fn append_restore_events(
    services: &ActionServices,
    audit: &mut FileAuditSink,
    loaded: &SessionState,
    report: &RestoreReport,
    limitations: &mut Vec<Limitation>,
) {
    let events = report
        .outcomes
        .iter()
        .filter_map(|outcome| restore_event(loaded, outcome));

    for event in events {
        if let Err(error) = audit.append(event, (services.clock)()) {
            let what = Message::new(AUDIT_NOT_WRITTEN_ID);

            limitations.push(Limitation::new(
                what,
                error.to_message(),
                LimitationSeverity::Partial,
            ));
            break;
        } // End of if let Err append.
    } // End of for event.
} // End of fn append_restore_events.

/// Adds the restored count and the rendered refusals of `report` to `view`.
fn tally_restore(text: &GuiText, report: &RestoreReport, view: &mut RestoreView) {
    let restored: u32 = u32::try_from(count_restored(report)).unwrap_or(u32::MAX);

    view.restored = view.restored.saturating_add(restored);

    for outcome in &report.outcomes {
        if let RestoreOutcome::Refused { error, .. } = outcome {
            view.failed.push(render_text(text, &error.to_message()));
        } // End of if let Refused.
    } // End of for outcome.
} // End of fn tally_restore.

/// Restores one Recycle Bin entry through the shell; a refusal is a line of `failed`.
fn restore_recycled(
    text: &GuiText,
    services: &ActionServices,
    (entry, original, deleted_at): (&RecycleBinEntry, &Path, FileTime),
    view: &mut RestoreView,
) {
    match services
        .recycle_reader
        .undelete(entry, original, deleted_at)
    {
        Ok(()) => view.restored = view.restored.saturating_add(1),
        Err(error) => view.failed.push(render_text(text, &error.to_message())),
    } // End of match undelete.
} // End of fn restore_recycled.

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
        .map_or(0, Prepared::stored_bytes);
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::commands::plan::{build_plan, execute_plan};
    use crate::commands::session::test_rig::{Rig, bin_entry, write};
    use candor_testkit::fakes::recovery::{FakeRecycleBinReader, FakeVolumeIdentity};

    /// Plans `rule` and runs the item at `path` only.
    #[expect(
        clippy::unwrap_used,
        reason = "a fixture helper stops the test on a setup failure"
    )]
    fn run_one(rig: &Rig, rule: &str, path: &Path) {
        let view = build_plan(&rig.state, &[rule.to_owned()]).unwrap();
        let shown: String = path.display().to_string();
        let index: u32 = view
            .items
            .iter()
            .find(|item| item.path == shown)
            .unwrap()
            .index;

        execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], true).unwrap();

        let run =
            execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &[index], false).unwrap();

        assert_eq!(run.done, 1, "{run:?}");
    } // End of fn run_one.

    #[test]
    fn undo_restores_a_quarantined_item_with_its_content() {
        let rig = Rig::new("gui-undo-quarantine");
        let file = rig.temp().join("old.tmp");

        write(&file, "content to bring back");
        run_one(&rig, "win.user-temp", &file);
        assert!(!file.exists());

        let entries = list_undo(&rig.state).unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry.original_path == file.display().to_string())
            .unwrap();

        assert_eq!(entry.location, LOCATION_QUARANTINE);

        let restored = restore_entries(&rig.state, std::slice::from_ref(&entry.entry_id)).unwrap();

        assert_eq!(restored.restored, 1, "{restored:?}");
        assert!(restored.failed.is_empty());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "content to bring back"
        );
    } // End of fn undo_restores_a_quarantined_item_with_its_content.

    #[test]
    fn undo_lists_only_the_recycle_bin_entries_candor_made() {
        let make_bin = |(root, now): (&Path, FileTime)| {
            let ours = root.join(r"Users\me\Downloads\setup.zip");
            let foreign = root.join(r"Users\me\Downloads\other.zip");
            let data = root.join(r"bin\$RABC.zip");
            let other_data = root.join(r"bin\$RDEF.zip");
            let mut bin = FakeRecycleBinReader::new();

            write(&data, "recycled bytes");
            write(&other_data, "someone else's bytes");
            bin.add_entry(bin_entry(root, &ours, &data, now));
            bin.add_entry(bin_entry(root, &foreign, &other_data, now));
            bin
        };
        let rig = Rig::with("gui-undo-recycle", make_bin, FakeVolumeIdentity::new());
        let download = rig.downloads().join("setup.zip");

        write(&download, "an old download");
        write(&rig.downloads().join("other.zip"), "not selected");
        run_one(&rig, "downloads.old", &download);

        let entries = list_undo(&rig.state).unwrap();
        let recycled: Vec<&UndoEntryView> = entries
            .iter()
            .filter(|entry| entry.location == LOCATION_RECYCLE_BIN)
            .collect();

        assert_eq!(recycled.len(), 1, "{entries:?}");
        assert_eq!(recycled[0].original_path, download.display().to_string());

        let restored = restore_entries(&rig.state, &[recycled[0].entry_id.clone()]).unwrap();
        let calls = rig.bin.undeleted();

        assert_eq!(restored.restored, 1, "{restored:?}");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, download);
        assert_eq!(calls[0].2, rig.now);
    } // End of fn undo_lists_only_the_recycle_bin_entries_candor_made.

    #[test]
    fn restore_refuses_an_id_the_listing_did_not_show() {
        let rig = Rig::new("gui-undo-unknown");
        let listed = list_undo(&rig.state).unwrap();
        let refused = restore_entries(&rig.state, &["u7".to_owned()]).unwrap_err();
        let malformed = restore_entries(&rig.state, &["../x".to_owned()]).unwrap_err();

        assert!(listed.is_empty());
        assert_eq!(refused.message_id, UNKNOWN_ENTRY_ID);
        assert_eq!(malformed.message_id, UNKNOWN_ENTRY_ID);
    } // End of fn restore_refuses_an_id_the_listing_did_not_show.
} // End of mod tests.
