//! The Recover page: files deleted by other means, from the Phase 4 source a standard user can
//! read (the Recycle Bin of one drive), recovered only into a folder on another volume and
//! disk. Separate from the Undo page (PLAN.md H.1); raw-volume, image and shadow-copy sources
//! need administrator rights or a file the user picks and stay in the CLI.
//!
//! Recovered files are written as new files (never overwriting); every item is audited and the
//! run is recorded in history with the destination's free space before and after.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use candor_core::audit::{AuditReceipt, FileAuditSink};
use candor_core::cleaning::PlanHash;
use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::execute::VolumeMeasurement;
use candor_core::history::{HistoryRecord, HistoryStore};
use candor_core::recovery::plan::{
    ConfirmedRecoveryPlan, PlanTarget, RecoveryPlan, RecoveryPlanId, RecoveryPlanItem,
    SourceBinding, recovery_plan_hash,
};
use candor_core::recovery::recycle::{RecycleScan, recycle_candidates};
use candor_core::recovery::report::{
    HistoryInputs, RecoveryRun, append_item_audit, history_record,
};
use candor_core::recovery::restore::{
    ItemOutcome, ItemResult, RestoreServices, RestoreSummary, SkipReason, check_destination,
    restore,
};
use candor_core::recovery::{CandidateId, RecoveryCandidate, RecoveryError};
use candor_os::{
    CancelToken, FileTime, FreeSpace, Message, OsError, OsTarget, RecycleBinListing,
    VolumeIdentity, WideText,
};
use serde::Serialize;

use crate::commands::session::{
    AUDIT_DIR, ActionServices, HISTORY_FILE, RecoverListing, core_error, data_path, ensure_dir,
    message_error, render_text, rfc3339, run_blocking, volume_root_of,
};
use crate::error::GuiError;
use crate::state::{GuiState, lock};
use crate::text::GuiText;

/// The message id of a volume text that is not a drive (`D:` or `D:\`).
pub const BAD_VOLUME_ID: &str = "gui-error-volume";
/// The message id of a recovery asked before any listing.
pub const LIST_FIRST_ID: &str = "gui-error-recover-list-first";
/// The message id of a destination that is not an absolute path.
pub const DESTINATION_NOT_ABSOLUTE_ID: &str = "gui-error-destination-not-absolute";
/// The message id of a Recycle Bin candidate's detail line.
pub const DETAIL_RECYCLE_BIN_ID: &str = "gui-recover-detail-recycle-bin";
/// The message id of an item skipped because its data cannot be read.
pub const SKIP_UNREADABLE_ID: &str = "gui-recover-skip-unreadable";
/// The message id of an item skipped because the run was cancelled.
pub const SKIP_CANCELLED_ID: &str = "gui-recover-skip-cancelled";
/// The message id of a real recovery that does not match the last dry run.
pub const RECOVER_DRY_RUN_FIRST_ID: &str = "gui-error-recover-dry-run-first";
/// The message id of a dry-run line (the path a file would be written as).
pub const WOULD_WRITE_ID: &str = "gui-recover-would-write";

/// One recoverable file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverableView {
    /// The candidate id.
    pub id: String,
    /// The original path or name, for display.
    pub name: String,
    /// The bytes.
    pub bytes: u64,
    /// The rendered source and deletion time.
    pub detail: String,
} // End of struct RecoverableView.

/// The outcome of a recovery, or of its dry run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverResultView {
    /// True for a dry run (nothing was written).
    pub dry_run: bool,
    /// The hash of the previewed plan, which the real run must send back.
    pub plan_hash: String,
    /// Rendered dry-run lines, one per file that would be written (empty after a real run).
    pub planned: Vec<String>,
    /// Files recovered (0 in a dry run).
    pub recovered: u32,
    /// Rendered failures.
    pub failed: Vec<String>,
} // End of struct RecoverResultView.

/// Lists recoverable files of `volume` (for example `D:`) that a standard user can read.
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn recover_list(
    app: tauri::AppHandle,
    volume: String,
) -> Result<Vec<RecoverableView>, GuiError> {
    run_blocking(app, move |state| list_recoverable(state, &volume)).await
} // End of fn recover_list.

/// Previews (`dry_run`) or recovers the named candidates into `destination` (refused on the
/// source volume); a real recovery needs the `plan_hash` of a dry run of the same files and
/// destination.
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn recover_files(
    app: tauri::AppHandle,
    ids: Vec<String>,
    destination: String,
    dry_run: bool,
    plan_hash: Option<String>,
) -> Result<RecoverResultView, GuiError> {
    run_blocking(app, move |state| {
        let request = RecoverRequest {
            ids: &ids,
            destination: &destination,
            mode: RecoverMode::of(dry_run, plan_hash.as_deref()),
        };

        recover_into(state, &request)
    })
    .await
} // End of fn recover_files.

/// Whether a recovery is a dry run or a real run of a previewed plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverMode<'a> {
    /// List what would be written; nothing is.
    DryRun,
    /// Write the files of the dry run whose plan hash is this text (`None` when the page sent
    /// none, which is refused).
    Run(Option<&'a str>),
} // End of enum RecoverMode.

impl<'a> RecoverMode<'a> {
    /// The mode of the IPC arguments.
    #[must_use]
    pub fn of(dry_run: bool, plan_hash: Option<&'a str>) -> Self {
        if dry_run {
            Self::DryRun
        } else {
            Self::Run(plan_hash)
        } // End of if dry_run.
    } // End of fn of.
} // End of impl RecoverMode.

/// One recovery request from the Recover page.
#[derive(Debug, Clone, Copy)]
pub struct RecoverRequest<'a> {
    /// The candidate ids (decimal text) of the last listing.
    pub ids: &'a [String],
    /// The destination folder (absolute, on another volume and disk).
    pub destination: &'a str,
    /// Dry run or real run.
    pub mode: RecoverMode<'a>,
} // End of struct RecoverRequest.

/// The Recycle Bin candidates of one drive; the listing is kept for `recover_into`.
///
/// # Errors
///
/// [`GuiError`] `gui-error-volume` for text that is not a drive; the listing error.
pub fn list_recoverable(state: &GuiState, volume: &str) -> Result<Vec<RecoverableView>, GuiError> {
    let text: &GuiText = &state.text;
    let drive_root: PathBuf = parse_drive(volume).ok_or_else(|| {
        let message = Message::new(BAD_VOLUME_ID).with_arg("volume", volume.to_owned());

        GuiError::from_message(text, &message)
    })?;
    let mut session = lock(&state.actions);
    let services: &ActionServices = session.services_or(text)?;
    let listing: RecycleBinListing = services
        .recycle_reader
        .list(&CancelToken::new())
        .map_err(|error| core_error(text, error))?;
    let scan: RecycleScan = recycle_candidates(&drive_listing(listing, &drive_root));
    let views: Vec<RecoverableView> = scan
        .candidates
        .iter()
        .map(|candidate| candidate_view(text, candidate))
        .collect();

    session.recoverable = Some(RecoverListing {
        drive_root,
        candidates: scan.candidates,
        limitations: scan.limitations,
    });
    // A new listing makes the last dry run stale: its candidates may be gone.
    session.pending_recovery = None;
    Ok(views)
} // End of fn list_recoverable.

/// Previews or recovers the named candidates of the last listing into the destination.
///
/// A dry run builds the plan, keeps it in the session and returns its hash and the paths that
/// would be written; a real run writes only that kept plan, when the page presents its hash
/// with the same selection and destination.
///
/// # Errors
///
/// [`GuiError`]: `gui-error-recover-list-first`, `gui-error-destination-not-absolute`,
/// `recovery-error-destination-same-volume` / `-same-disk` (checked before anything is
/// created), an unknown candidate, `gui-error-recover-dry-run-first` for a run that does not
/// match the last dry run, and audit, history or write errors.
pub fn recover_into(
    state: &GuiState,
    request: &RecoverRequest<'_>,
) -> Result<RecoverResultView, GuiError> {
    let text: &GuiText = &state.text;
    let mut session = lock(&state.actions);
    let services: &ActionServices = session.services_or(text)?;
    let listing: &RecoverListing = session
        .recoverable
        .as_ref()
        .ok_or_else(|| message_error(text, LIST_FIRST_ID))?;
    let folder: PathBuf = PathBuf::from(request.destination);

    if !folder.is_absolute() {
        return Err(message_error(text, DESTINATION_NOT_ABSOLUTE_ID));
    } // End of if not absolute.

    let source: VolumeIdentity = services
        .volume_identity
        .identify_path(&listing.drive_root)
        .map_err(|error| core_error(text, error))?;

    // Refused before any plan, folder or file exists (the restore checks it again).
    check_destination(&source, services.volume_identity.as_ref(), &folder)
        .map_err(|error| core_error(text, error))?;

    let selected: Vec<CandidateId> =
        parse_ids(request.ids).map_err(|error| core_error(text, error))?;

    match request.mode {
        RecoverMode::DryRun => {
            let confirmed: ConfirmedRecoveryPlan =
                confirm_plan(services, listing, &folder, &selected)
                    .map_err(|error| core_error(text, error))?;
            let view: RecoverResultView = preview_view(text, &confirmed);

            session.pending_recovery = Some(confirmed);
            Ok(view)
        }
        RecoverMode::Run(presented) => {
            let previewed: &ConfirmedRecoveryPlan = session
                .pending_recovery
                .as_ref()
                .filter(|pending| is_previewed(pending, presented, &folder, &selected))
                .ok_or_else(|| message_error(text, RECOVER_DRY_RUN_FIRST_ID))?;
            let view: RecoverResultView =
                run_recovery(state, services, listing, previewed, &source)?;

            session.pending_recovery = None;
            Ok(view)
        }
    } // End of match mode.
} // End of fn recover_into.

/// Whether `pending` is the dry run of this request: the presented hash is its hash, and the
/// destination and the selected set are the ones previewed.
fn is_previewed(
    pending: &ConfirmedRecoveryPlan,
    presented: Option<&str>,
    folder: &Path,
    selected: &[CandidateId],
) -> bool {
    // A malformed hash is dropped on purpose: like a missing one, it matches no dry run, and
    // the caller refuses with the dry-run-first message.
    let presented_hash: Option<PlanHash> = presented.and_then(|text| text.trim().parse().ok());
    let is_same_hash = presented_hash == Some(pending.hash());
    let is_same_folder = pending.plan().destination_folder == folder;
    let requested: BTreeSet<CandidateId> = selected.iter().copied().collect();
    let previewed: BTreeSet<CandidateId> = pending
        .selected_items()
        .map(|item| item.candidate)
        .collect();

    is_same_hash && is_same_folder && requested == previewed
} // End of fn is_previewed.

/// The dry-run view of `confirmed`: every file it would write, and its hash.
fn preview_view(text: &GuiText, confirmed: &ConfirmedRecoveryPlan) -> RecoverResultView {
    let planned: Vec<String> = confirmed
        .selected_items()
        .map(|item| {
            let path: String = item.destination.display().to_string();

            render_text(text, &Message::new(WOULD_WRITE_ID).with_arg("path", path))
        })
        .collect();

    RecoverResultView {
        dry_run: true,
        plan_hash: confirmed.hash().to_string(),
        planned,
        recovered: 0,
        failed: Vec::new(),
    }
} // End of fn preview_view.

/// The drive root of `volume` (`D:`, `D:\` or `D:/`), `None` for anything else.
fn parse_drive(volume: &str) -> Option<PathBuf> {
    let mut characters = volume.trim().chars();
    let letter: char = characters.next()?;
    let colon: char = characters.next()?;
    let rest: String = characters.collect();
    let is_letter = letter.is_ascii_alphabetic();
    let is_colon = colon == ':';
    let is_root_only = rest.is_empty() || rest == "\\" || rest == "/";
    let is_drive = is_letter && is_colon && is_root_only;

    is_drive.then(|| PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase())))
} // End of fn parse_drive.

/// `listing` keeping only the folders, entries and issues of `drive_root`.
fn drive_listing(listing: RecycleBinListing, drive_root: &Path) -> RecycleBinListing {
    let drive = ComparablePath::new(drive_root);
    let on_drive = |path: &Path| ComparablePath::new(&volume_root_of(path)) == drive;

    RecycleBinListing {
        folders: listing
            .folders
            .into_iter()
            .filter(|folder| on_drive(&folder.drive_root))
            .collect(),
        entries: listing
            .entries
            .into_iter()
            .filter(|entry| on_drive(&entry.drive_root))
            .collect(),
        issues: listing
            .issues
            .into_iter()
            .filter(|issue| is_issue_on(issue, &on_drive))
            .collect(),
    }
} // End of fn drive_listing.

/// Whether `issue` concerns a path `on_drive` accepts (an issue with no path is kept).
fn is_issue_on(issue: &OsError, on_drive: &dyn Fn(&Path) -> bool) -> bool {
    match issue.target() {
        OsTarget::Path(path) => on_drive(path),
        _ => true,
    } // End of match target.
} // End of fn is_issue_on.

/// The view of one candidate.
fn candidate_view(text: &GuiText, candidate: &RecoveryCandidate) -> RecoverableView {
    let shown: Option<&WideText> = candidate.path.as_ref().or(candidate.name.as_ref());
    let deleted: String = candidate.times.deleted.map(rfc3339).unwrap_or_default();
    let detail = Message::new(DETAIL_RECYCLE_BIN_ID).with_arg("deleted", deleted);

    RecoverableView {
        id: candidate.id.0.to_string(),
        name: shown.map(WideText::to_string_lossy).unwrap_or_default(),
        bytes: candidate.size,
        detail: render_text(text, &detail),
    }
} // End of fn candidate_view.

/// The candidate ids of `ids` (decimal text).
fn parse_ids(ids: &[String]) -> Result<Vec<CandidateId>, RecoveryError> {
    ids.iter()
        .map(|id| {
            id.trim()
                .parse::<u32>()
                .map(CandidateId)
                .map_err(|_| RecoveryError::UnknownCandidate(u32::MAX))
        })
        .collect()
} // End of fn parse_ids.

/// Builds the recovery plan of the listing for `folder` and confirms `selected` against its
/// own hash, for the dry run; the real run then needs the page to present that hash back.
fn confirm_plan(
    services: &ActionServices,
    listing: &RecoverListing,
    folder: &Path,
    selected: &[CandidateId],
) -> Result<ConfirmedRecoveryPlan, RecoveryError> {
    let now: FileTime = (services.clock)();
    let key: WideText = wide_of(&listing.drive_root);
    let target = PlanTarget {
        id: RecoveryPlanId(format!("recover-{:016x}", now.0)),
        source: SourceBinding {
            key: key.clone(),
            image: None,
        },
        source_label: key,
        destination_folder: folder.to_path_buf(),
    };
    let plan: RecoveryPlan = RecoveryPlan::build(target, &listing.candidates);
    let hash: PlanHash = recovery_plan_hash(&plan)?;

    ConfirmedRecoveryPlan::confirm(plan, &hash, selected)
} // End of fn confirm_plan.

/// `path` as UTF-16 units (no lossy round trip on Windows).
fn wide_of(path: &Path) -> WideText {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        WideText::from_units(path.as_os_str().encode_wide().collect())
    }
    #[cfg(not(windows))]
    {
        WideText::from_str_units(&path.to_string_lossy())
    }
} // End of fn wide_of.

/// Writes the confirmed items, audits each one and records the run in history.
fn run_recovery(
    state: &GuiState,
    services: &ActionServices,
    listing: &RecoverListing,
    confirmed: &ConfirmedRecoveryPlan,
    source: &VolumeIdentity,
) -> Result<RecoverResultView, GuiError> {
    let text: &GuiText = &state.text;
    let folder: &Path = &confirmed.plan().destination_folder;

    ensure_dir(text, state.data.dir())?;

    // Opened before anything is written: an audit log that cannot be opened stops the run.
    let mut audit: FileAuditSink = FileAuditSink::open(&data_path(state, AUDIT_DIR))
        .map_err(|error| core_error(text, error))?;
    let mut audit_head: Option<AuditReceipt> = None;
    let started_at: FileTime = (services.clock)();
    let before: Option<FreeSpace> = services.free_space.free_space(folder).ok();
    let summary: RestoreSummary = {
        let clock = &services.clock;
        let mut recorder = |item: &RecoveryPlanItem, result: &ItemResult| {
            let receipt: AuditReceipt =
                append_item_audit(&mut audit, confirmed, item, &result.outcome, clock())?;

            audit_head = Some(receipt);
            Ok(())
        };
        let mut restore_services = RestoreServices {
            probe: services.volume_identity.as_ref(),
            writer: services.recovered_files.as_ref(),
            content: services.content.as_ref(),
            blocks: None,
            shadow: None,
            recorder: Some(&mut recorder),
        };

        restore(
            confirmed,
            source,
            &mut restore_services,
            &CancelToken::new(),
        )
        .map_err(|error| core_error(text, error))?
    }; // End of block summary.
    let after: Option<FreeSpace> = services.free_space.free_space(folder).ok();
    let run = RecoveryRun {
        plan: confirmed,
        summary: &summary,
        limitations: &listing.limitations,
        audit_head,
    };
    let inputs = HistoryInputs {
        started_at,
        finished_at: (services.clock)(),
        measurements: before
            .map(|measured| VolumeMeasurement {
                before: measured,
                after,
            })
            .into_iter()
            .collect(),
        report_paths: Vec::new(),
    };
    let record: HistoryRecord = history_record(&run, inputs);
    let mut history: HistoryStore = HistoryStore::open(&data_path(state, HISTORY_FILE))
        .map_err(|error| core_error(text, error))?;

    history
        .insert(&record)
        .map_err(|error| core_error(text, error))?;
    Ok(result_view(text, &summary))
} // End of fn run_recovery.

/// The view of a finished recovery.
fn result_view(text: &GuiText, summary: &RestoreSummary) -> RecoverResultView {
    let failed: Vec<String> = summary
        .results
        .iter()
        .filter_map(|result| failure_message(&result.outcome))
        .map(|message| render_text(text, &message))
        .collect();

    RecoverResultView {
        dry_run: false,
        plan_hash: String::new(),
        planned: Vec::new(),
        recovered: u32::try_from(summary.files_written).unwrap_or(u32::MAX),
        failed,
    }
} // End of fn result_view.

/// The message of an item that was not written.
fn failure_message(outcome: &ItemOutcome) -> Option<Message> {
    match outcome {
        ItemOutcome::Written { .. } => None,
        ItemOutcome::Skipped { reason } => Some(Message::new(skip_id(*reason))),
        ItemOutcome::Failed { error, .. } => Some(error.clone()),
    } // End of match outcome.
} // End of fn failure_message.

/// The message id of a skip reason.
fn skip_id(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Unreadable => SKIP_UNREADABLE_ID,
        SkipReason::Cancelled => SKIP_CANCELLED_ID,
    } // End of match reason.
} // End of fn skip_id.

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::commands::session::test_rig::{Rig, bin_entry, volume, write};
    use candor_testkit::fakes::recovery::{FakeRecycleBinReader, FakeVolumeIdentity};

    /// A rig whose bin holds one entry on `drive`; the sandbox drive (`D:`, also spelled
    /// `\\?\D:`) is volume B on disk 2 and `E:` is volume A on disk 1.
    fn rig_with_entry(name: &str, drive: &'static str) -> Rig {
        let make_bin = move |(root, now): (&Path, FileTime)| {
            let data = root.join(r"bin\$RABC.txt");
            let mut bin = FakeRecycleBinReader::new();

            write(&data, "deleted long ago");
            bin.add_entry(bin_entry(
                Path::new(drive),
                &Path::new(drive).join(r"notes\plan.txt"),
                &data,
                now,
            ));
            bin
        };
        let mut identity = FakeVolumeIdentity::new();

        identity.add_prefix(r"E:\", volume(r"\\?\Volume{a}\", 1));
        identity.add_prefix(r"D:\", volume(r"\\?\Volume{b}\", 2));
        // The sandbox hands out extended-length paths; they name the same volume.
        identity.add_prefix(r"\\?\D:\", volume(r"\\?\Volume{b}\", 2));
        Rig::with(name, make_bin, identity)
    } // End of fn rig_with_entry.

    /// `recover_into` with `ids`, `destination` and `mode`.
    fn recover(
        rig: &Rig,
        ids: &[String],
        destination: &Path,
        mode: RecoverMode<'_>,
    ) -> Result<RecoverResultView, GuiError> {
        let destination: String = destination.display().to_string();
        let request = RecoverRequest {
            ids,
            destination: &destination,
            mode,
        };

        recover_into(&rig.state, &request)
    } // End of fn recover.

    #[test]
    fn recovery_to_the_source_volume_is_refused_before_anything_is_written() {
        let rig = rig_with_entry("gui-recover-same-volume", r"D:\");
        let listed = list_recoverable(&rig.state, "D:").unwrap();
        let destination = rig.sandbox.path().join("out");
        let refused = recover(
            &rig,
            &[listed[0].id.clone()],
            &destination,
            RecoverMode::DryRun,
        )
        .unwrap_err();

        assert_eq!(listed.len(), 1);
        assert_eq!(refused.message_id, "recovery-error-destination-same-volume");
        assert!(!destination.exists());
        assert!(!rig.history_path().exists());
    } // End of fn recovery_to_the_source_volume_is_refused_before_anything_is_written.

    #[test]
    fn a_dry_run_writes_nothing_then_its_hash_recovers_the_file() {
        let rig = rig_with_entry("gui-recover-other-disk", r"E:\");
        let listed = list_recoverable(&rig.state, "e:").unwrap();
        let ids: Vec<String> = vec![listed[0].id.clone()];
        let destination = rig.sandbox.path().join("out");
        let preview = recover(&rig, &ids, &destination, RecoverMode::DryRun).unwrap();

        assert!(preview.dry_run);
        assert_eq!(preview.planned.len(), 1, "{preview:?}");
        assert_eq!(preview.recovered, 0);
        assert!(!destination.exists(), "a dry run writes nothing");
        assert!(!rig.history_path().exists());

        let mode = RecoverMode::Run(Some(preview.plan_hash.as_str()));
        let result = recover(&rig, &ids, &destination, mode).unwrap();

        assert!(!result.dry_run);
        assert_eq!(result.recovered, 1, "{result:?}");
        assert!(result.failed.is_empty());
        assert!(rig.history_path().exists());
    } // End of fn a_dry_run_writes_nothing_then_its_hash_recovers_the_file.

    #[test]
    fn a_run_without_a_matching_dry_run_writes_nothing() {
        let rig = rig_with_entry("gui-recover-dry-run-first", r"E:\");
        let listed = list_recoverable(&rig.state, "E:").unwrap();
        let ids: Vec<String> = vec![listed[0].id.clone()];
        let destination = rig.sandbox.path().join("out");
        let other_folder = rig.sandbox.path().join("elsewhere");
        let no_dry_run = recover(&rig, &ids, &destination, RecoverMode::Run(None)).unwrap_err();
        let preview = recover(&rig, &ids, &destination, RecoverMode::DryRun).unwrap();
        let wrong_hash: String = "0".repeat(64);
        let mismatch = recover(
            &rig,
            &ids,
            &destination,
            RecoverMode::Run(Some(&wrong_hash)),
        )
        .unwrap_err();
        let moved = recover(
            &rig,
            &ids,
            &other_folder,
            RecoverMode::Run(Some(&preview.plan_hash)),
        )
        .unwrap_err();

        // Listing again makes the dry run stale.
        list_recoverable(&rig.state, "E:").unwrap();

        let stale = recover(
            &rig,
            &ids,
            &destination,
            RecoverMode::Run(Some(&preview.plan_hash)),
        )
        .unwrap_err();

        for refused in [&no_dry_run, &mismatch, &moved, &stale] {
            assert_eq!(refused.message_id, RECOVER_DRY_RUN_FIRST_ID);
        } // End of for refused.
        assert!(!destination.exists() && !other_folder.exists());
        assert!(!rig.history_path().exists());
    } // End of fn a_run_without_a_matching_dry_run_writes_nothing.

    #[test]
    fn bad_volume_text_missing_listing_and_relative_destination_are_refused() {
        let rig = rig_with_entry("gui-recover-refusals", r"E:\");
        let bad_volume = list_recoverable(&rig.state, r"E:\Users").unwrap_err();
        let not_listed = recover(
            &rig,
            &["0".to_owned()],
            Path::new(r"D:\out"),
            RecoverMode::DryRun,
        )
        .unwrap_err();
        let listed = list_recoverable(&rig.state, "E:").unwrap();
        let relative = recover(
            &rig,
            &[listed[0].id.clone()],
            Path::new("out"),
            RecoverMode::DryRun,
        )
        .unwrap_err();
        let other_drive = list_recoverable(&rig.state, "F:").unwrap();

        assert_eq!(bad_volume.message_id, BAD_VOLUME_ID);
        assert_eq!(not_listed.message_id, LIST_FIRST_ID);
        assert_eq!(relative.message_id, DESTINATION_NOT_ABSOLUTE_ID);
        assert!(
            other_drive.is_empty(),
            "another drive's entries are not listed"
        );
    } // End of fn bad_volume_text_missing_listing_and_relative_destination_are_refused.

    #[test]
    fn drive_text_is_parsed_strictly() {
        assert_eq!(parse_drive("d:"), Some(PathBuf::from(r"D:\")));
        assert_eq!(parse_drive(r"D:\"), Some(PathBuf::from(r"D:\")));
        assert_eq!(parse_drive("D:/"), Some(PathBuf::from(r"D:\")));
        assert_eq!(parse_drive(r"\\host\C$"), None);
        assert_eq!(parse_drive(r"\\?\D:\"), None);
        assert_eq!(parse_drive("1:"), None);
        assert_eq!(parse_drive(""), None);
    } // End of fn drive_text_is_parsed_strictly.
} // End of mod tests.
