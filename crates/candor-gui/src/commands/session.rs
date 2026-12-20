//! The session of the action pages: pending plans by id, the last plan and execution (for the
//! reports), what Candor sent to the Recycle Bin, and the OS services those pages use.
//!
//! The frontend never sends paths to delete: `plan_build` stores the core's plan here and
//! returns its id and hash; `plan_execute` accepts only that id with a matching hash (PLAN.md
//! "Destructive actions"). The GUI never elevates: its [`Elevation`] refuses, and a plan whose
//! selection needs administrator rights is refused before anything runs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use candor_core::CoreError;
use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::cleaning::{CleanupPlan, ConfirmedPlan, PlanAction, PlanHash};
use candor_core::execute::{
    ElevationNotice, ElevationRecord, ExecutionSummary, QuarantineReceipt, QuarantineRoute,
    VerifiedItem,
};
use candor_core::quarantine::{
    FsJournal, NoObserver, QuarantineError, QuarantineIo, QuarantineStore, SessionId, SystemClock,
};
use candor_core::recovery::RecoveryCandidate;
use candor_core::recovery::plan::ConfirmedRecoveryPlan;
use candor_os::cleaning::{
    Elevation, FileIdentity, FileOperations, FreeSpaceProbe, InUseProbe, KnownFolders,
    OsCommandRunner, RecycleBin, SyncRootProbe,
};
use candor_os::{
    CancelToken, ContentReader, FileTime, Limitation, Message, OsError, OsErrorKind, OsOperation,
    OsTarget, RecoveredFileWriter, RecycleBinEntry, RecycleBinReader, ResourceProbe,
    VolumeIdentityProbe, VolumeSource,
};
use tauri::Manager;

use crate::error::GuiError;
use crate::state::GuiState;
use crate::text::GuiText;

/// The history database in the data folder (the CLI uses the same name).
pub const HISTORY_FILE: &str = "history.sqlite";
/// The exclusion list in the data folder (the CLI uses the same name).
pub const EXCLUSIONS_FILE: &str = "exclusions.toml";
/// The audit log folder in the data folder.
pub const AUDIT_DIR: &str = "audit";
/// The report folder in the data folder.
pub const REPORTS_DIR: &str = "reports";
/// The message id of an unknown or already executed plan id.
pub const PLAN_UNKNOWN_ID: &str = "gui-error-plan-unknown";
/// The message id of a run whose selection is empty.
pub const NOTHING_SELECTED_ID: &str = "gui-error-nothing-selected";
/// The message id of a selection that needs administrator rights (the GUI never asks).
pub const NEEDS_ADMIN_ID: &str = "gui-error-needs-admin";
/// The message id of a real run whose selection was not dry-run first.
pub const DRY_RUN_FIRST_ID: &str = "gui-error-dry-run-first";

/// A clock the services read (tests pass a fixed time).
pub type Clock = Box<dyn Fn() -> FileTime + Send + Sync>;

/// Every OS service the action pages use; the composition root passes the Windows ones, tests
/// pass candor-testkit fakes. The volume walker is [`GuiState::volume`].
pub struct ActionServices {
    /// Known folders and environment variables.
    pub folders: Box<dyn KnownFolders>,
    /// The cloud sync-root probe.
    pub sync_roots: Box<dyn SyncRootProbe>,
    /// The files-in-use probe.
    pub in_use: Box<dyn InUseProbe>,
    /// The process listing.
    pub processes: Box<dyn ResourceProbe>,
    /// Identity by handle.
    pub identity: Box<dyn FileIdentity>,
    /// Free space per volume (measured before and after every run).
    pub free_space: Box<dyn FreeSpaceProbe>,
    /// Moves, copies, metadata and deletes.
    pub file_ops: Box<dyn FileOperations>,
    /// The Recycle Bin route of a cleanup.
    pub recycle_bin: Box<dyn RecycleBin>,
    /// Content reads for hashing.
    pub content: Box<dyn ContentReader>,
    /// The fixed-catalogue OS command runner (no admin).
    pub runner: Box<dyn OsCommandRunner>,
    /// Lists the Recycle Bin and restores from it through the shell (no admin).
    pub recycle_reader: Box<dyn RecycleBinReader>,
    /// Which volume and disks a path lives on (recovery destinations).
    pub volume_identity: Box<dyn VolumeIdentityProbe>,
    /// Creates recovered files (never overwrites).
    pub recovered_files: Box<dyn RecoveredFileWriter>,
    /// The Windows build number, when known.
    pub os_build: Option<u32>,
    /// The volume root whose `.candor-quarantine` store is used; `None` (the program) means
    /// the volume of each quarantined item, so a quarantine is a move, never a copy. Tests
    /// point it at a sandbox folder.
    pub quarantine_volume: Option<PathBuf>,
    /// The current time.
    pub clock: Clock,
} // End of struct ActionServices.

impl std::fmt::Debug for ActionServices {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActionServices")
            .field("os_build", &self.os_build)
            .field("quarantine_volume", &self.quarantine_volume)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for ActionServices.

/// One plan waiting for the user's confirmation.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingPlan {
    /// The core's plan, exactly as shown.
    pub plan: CleanupPlan,
    /// Its hash (what the frontend must send back).
    pub plan_hash: PlanHash,
    /// The sorted, de-duplicated selection of the last dry run (`None` before any): a real run
    /// is accepted only for exactly this selection, so the dry run always comes first.
    pub dry_run_selection: Option<Vec<u32>>,
} // End of struct PendingPlan.

/// One item Candor sent to the Recycle Bin in this session (the Undo page offers it back).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycledRecord {
    /// The item's path when it was recycled.
    pub path: PathBuf,
    /// When the run started.
    pub started_at: FileTime,
    /// When the run finished.
    pub finished_at: FileTime,
} // End of struct RecycledRecord.

/// One entry of the last Undo listing, addressed by its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoTarget {
    /// A quarantined item.
    Quarantine {
        /// The volume root of the store.
        volume: PathBuf,
        /// The session.
        session: SessionId,
        /// The plan item.
        item: candor_core::cleaning::ItemId,
    },
    /// A Recycle Bin entry Candor made.
    RecycleBin {
        /// The bin entry.
        entry: RecycleBinEntry,
        /// The original path recorded in its `$I` file.
        original: PathBuf,
        /// The deletion time recorded in its `$I` file.
        deleted_at: FileTime,
    },
} // End of enum UndoTarget.

/// The last Recover listing: the candidates of one drive's Recycle Bin.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoverListing {
    /// The drive root listed (`D:\`).
    pub drive_root: PathBuf,
    /// The candidates, ids as listed.
    pub candidates: Vec<RecoveryCandidate>,
    /// What the listing could not read.
    pub limitations: Vec<Limitation>,
} // End of struct RecoverListing.

/// Pending plans, the action pages' memory and their services.
#[derive(Debug, Default)]
pub struct ActionSession {
    /// The services; `None` where Candor's services do not exist (every action then fails
    /// with `gui-error-unavailable`).
    pub(crate) services: Option<ActionServices>,
    /// Plans built and not yet executed, by plan id.
    pub(crate) pending: BTreeMap<String, PendingPlan>,
    /// The last plan built (the plan report).
    pub(crate) last_plan: Option<CleanupPlan>,
    /// The last execution (the execution report).
    pub(crate) last_execution: Option<(ConfirmedPlan, ExecutionSummary)>,
    /// What this session sent to the Recycle Bin.
    pub(crate) recycled: Vec<RecycledRecord>,
    /// The last Undo listing.
    pub(crate) undo_targets: Vec<UndoTarget>,
    /// The last Recover listing.
    pub(crate) recoverable: Option<RecoverListing>,
    /// The recovery plan of the last Recover dry run: a real recovery runs only this plan,
    /// presented back by its hash with the same selection and destination.
    pub(crate) pending_recovery: Option<ConfirmedRecoveryPlan>,
    /// The last plan sequence number (keeps plan ids unique within one clock tick).
    pub(crate) plan_sequence: u64,
} // End of struct ActionSession.

impl ActionSession {
    /// The session with the Windows services (no services elsewhere, or when the command
    /// runner cannot start).
    #[must_use]
    pub fn new() -> Self {
        Self {
            services: platform_services(),
            ..Self::default()
        }
    } // End of fn new.

    /// The session over `services` (tests pass candor-testkit fakes).
    #[must_use]
    pub fn with_services(services: ActionServices) -> Self {
        Self {
            services: Some(services),
            ..Self::default()
        }
    } // End of fn with_services.

    /// The next plan sequence number.
    pub(crate) fn next_plan_sequence(&mut self) -> u64 {
        self.plan_sequence = self.plan_sequence.saturating_add(1);
        self.plan_sequence
    } // End of fn next_plan_sequence.

    /// The services, or the `gui-error-unavailable` error.
    pub(crate) fn services_or(&self, text: &GuiText) -> Result<&ActionServices, GuiError> {
        self.services
            .as_ref()
            .ok_or_else(|| message_error(text, crate::commands::UNAVAILABLE_ID))
    } // End of fn services_or.
} // End of impl ActionSession.

/// The Windows services.
#[cfg(windows)]
fn platform_services() -> Option<ActionServices> {
    use candor_os_windows::command_runner::WindowsCommandRunner;
    use candor_os_windows::content::WindowsContentReader;
    use candor_os_windows::file_ops::WindowsFileOperations;
    use candor_os_windows::free_space::WindowsFreeSpace;
    use candor_os_windows::identity::WindowsFileIdentity;
    use candor_os_windows::in_use::WindowsInUse;
    use candor_os_windows::known_folders::WindowsKnownFolders;
    use candor_os_windows::recovered_files::WindowsRecoveredFiles;
    use candor_os_windows::recycle::WindowsRecycleBin;
    use candor_os_windows::recycle_listing::WindowsRecycleBinReader;
    use candor_os_windows::resources::WindowsResourceProbe;
    use candor_os_windows::sync_root::WindowsSyncRoots;
    use candor_os_windows::volume_identity::WindowsVolumeIdentity;

    // Without the command runner no plan can run safely, so no action is offered.
    let runner: WindowsCommandRunner = WindowsCommandRunner::new().ok()?;

    Some(ActionServices {
        folders: Box::new(WindowsKnownFolders::new()),
        sync_roots: Box::new(WindowsSyncRoots::new()),
        in_use: Box::new(WindowsInUse::new()),
        processes: Box::new(WindowsResourceProbe::new()),
        identity: Box::new(WindowsFileIdentity::new()),
        free_space: Box::new(WindowsFreeSpace::new()),
        file_ops: Box::new(WindowsFileOperations::new()),
        recycle_bin: Box::new(WindowsRecycleBin::new()),
        content: Box::new(WindowsContentReader::new()),
        runner: Box::new(runner),
        recycle_reader: Box::new(WindowsRecycleBinReader::new()),
        volume_identity: Box::new(WindowsVolumeIdentity::new()),
        recovered_files: Box::new(WindowsRecoveredFiles::new()),
        // No build probe exists yet; rules with a `min_build` are then all kept (as the CLI).
        os_build: None,
        quarantine_volume: None,
        clock: Box::new(system_now),
    })
} // End of fn platform_services.

/// Candor's services exist only on Windows.
#[cfg(not(windows))]
fn platform_services() -> Option<ActionServices> {
    None
} // End of fn platform_services.

/// The current time (0 when the clock is before 1601, which no real clock is).
#[cfg(windows)]
fn system_now() -> FileTime {
    FileTime::from_system_time(std::time::SystemTime::now()).unwrap_or(FileTime(0))
} // End of fn system_now.

/// Runs `job` on Tauri's blocking pool with the managed [`GuiState`], so a long command never
/// blocks the IPC thread.
///
/// # Errors
///
/// The error `job` returns; `gui-error-unavailable` when the state is not managed or the
/// worker stopped.
pub(crate) async fn run_blocking<T, F>(app: tauri::AppHandle, job: F) -> Result<T, GuiError>
where
    T: Send + 'static,
    F: FnOnce(&GuiState) -> Result<T, GuiError> + Send + 'static,
{
    let worker: tauri::AppHandle = app.clone();
    let joined: Result<Result<T, GuiError>, tauri::Error> =
        tauri::async_runtime::spawn_blocking(move || run_with_state(&worker, job)).await;

    joined.unwrap_or_else(|_| Err(unmanaged_error(&app)))
} // End of fn run_blocking.

/// Runs `job` with the managed state of `app`.
fn run_with_state<T, F>(app: &tauri::AppHandle, job: F) -> Result<T, GuiError>
where
    F: FnOnce(&GuiState) -> Result<T, GuiError>,
{
    match app.try_state::<GuiState>() {
        Some(state) => job(&state),
        None => Err(unmanaged_error(app)),
    } // End of match try_state.
} // End of fn run_with_state.

/// `gui-error-unavailable`, rendered when the state is managed (its id otherwise).
fn unmanaged_error(app: &tauri::AppHandle) -> GuiError {
    let id: &'static str = crate::commands::UNAVAILABLE_ID;

    match app.try_state::<GuiState>() {
        Some(state) => message_error(&state.text, id),
        None => GuiError {
            message_id: id.to_owned(),
            text: id.to_owned(),
        },
    } // End of match try_state.
} // End of fn unmanaged_error.

/// `error` rendered through `text`.
pub(crate) fn core_error(text: &GuiText, error: impl Into<CoreError>) -> GuiError {
    let core: CoreError = error.into();

    GuiError::new(text, &core)
} // End of fn core_error.

/// The error of message `id` (no arguments).
pub(crate) fn message_error(text: &GuiText, id: &'static str) -> GuiError {
    let message = Message::new(id);

    GuiError::from_message(text, &message)
} // End of fn message_error.

/// `message` rendered, or its id when it cannot be rendered (a view never fails on text).
pub(crate) fn render_text(text: &GuiText, message: &Message) -> String {
    text.render(message)
        .unwrap_or_else(|_| message.id().to_owned())
} // End of fn render_text.

/// A file or folder of the data folder.
pub(crate) fn data_path(state: &GuiState, name: &str) -> PathBuf {
    state.data.dir().join(name)
} // End of fn data_path.

/// Creates `dir` (and its parents) when missing.
pub(crate) fn ensure_dir(text: &GuiText, dir: &Path) -> Result<(), GuiError> {
    std::fs::create_dir_all(dir)
        .map_err(|source| io_error(text, OsOperation::CreateDirectory, dir, source))
} // End of fn ensure_dir.

/// An I/O failure on `path` as a rendered OS error.
pub(crate) fn io_error(
    text: &GuiText,
    operation: OsOperation,
    path: &Path,
    source: std::io::Error,
) -> GuiError {
    let kind: OsErrorKind = match source.kind() {
        std::io::ErrorKind::NotFound => OsErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => OsErrorKind::AccessDenied,
        _ => OsErrorKind::Other,
    }; // End of match kind.
    let error: OsError =
        OsError::new(operation, OsTarget::Path(path.to_path_buf()), kind).with_source(source);

    core_error(text, error)
} // End of fn io_error.

/// The quarantine services over `services` and the volume walker.
pub(crate) fn quarantine_io<'a>(
    services: &'a ActionServices,
    listing: &'a dyn VolumeSource,
) -> QuarantineIo<'a> {
    QuarantineIo {
        files: services.file_ops.as_ref(),
        identity: services.identity.as_ref(),
        content: services.content.as_ref(),
        listing,
        journal: &FsJournal,
        clock: &SystemClock,
        observer: &NoObserver,
    }
} // End of fn quarantine_io.

/// The root of the volume holding `path` (`C:\` for `C:\Users\x`).
pub(crate) fn volume_root_of(path: &Path) -> PathBuf {
    path.ancestors()
        .last()
        .map_or_else(|| path.to_path_buf(), Path::to_path_buf)
} // End of fn volume_root_of.

/// `time` as RFC 3339 UTC text (`1970-01-01T00:00:00Z` for any time before 1970).
#[must_use]
pub fn rfc3339(time: FileTime) -> String {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
    const SECONDS_PER_DAY: u64 = 86_400;

    let seconds: u64 = (time.0 / TICKS_PER_SECOND).saturating_sub(UNIX_EPOCH_SECONDS);
    let days: u64 = seconds / SECONDS_PER_DAY;
    let of_day: u64 = seconds % SECONDS_PER_DAY;
    let (year, month, day): (u64, u64, u64) = civil_from_days(days);
    let hour: u64 = of_day / 3_600;
    let minute: u64 = (of_day % 3_600) / 60;
    let second: u64 = of_day % 60;

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
} // End of fn rfc3339.

/// The proleptic Gregorian date of `days` since 1970-01-01 (H. Hinnant's `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let shifted: u64 = days.saturating_add(719_468);
    let era: u64 = shifted / 146_097;
    let day_of_era: u64 = shifted % 146_097;
    let year_of_era: u64 =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year: u64 = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index: u64 = (5 * day_of_year + 2) / 153;
    let day: u64 = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month: u64 = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    }; // End of if month_index.
    let is_early_month = month <= 2;
    let year: u64 = year_of_era + era * 400 + u64::from(is_early_month);

    (year, month, day)
} // End of fn civil_from_days.

/// The GUI never elevates: every request is refused with `NeedsElevation`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoElevation;

impl Elevation for NoElevation {
    fn is_elevated(&self) -> Result<bool, OsError> {
        // Reported as not elevated even when it is: the GUI runs no admin step either way.
        Ok(false)
    } // End of fn is_elevated.

    fn run_elevated(&self, _request: &[u8], _cancel: &CancelToken) -> Result<Vec<u8>, OsError> {
        Err(OsError::new(
            OsOperation::Elevate,
            OsTarget::System,
            OsErrorKind::NeedsElevation,
        ))
    } // End of fn run_elevated.
} // End of impl Elevation for NoElevation.

/// No elevation runs, so no reason is ever shown; the refusal is in the results.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoNotice;

impl ElevationNotice for NoNotice {
    fn before_elevation(&mut self, _record: &ElevationRecord) {}
} // End of impl ElevationNotice for NoNotice.

/// The quarantine route of one run: a store on every volume that holds a selected quarantine
/// item, so each item is renamed within its own volume and never copied across volumes
/// (same composition as the CLI's).
pub(crate) struct VolumeStores<'a> {
    io: QuarantineIo<'a>,
    fixed_volume: Option<PathBuf>,
    stores: Vec<(ComparablePath, QuarantineStore<'a>)>,
} // End of struct VolumeStores.

impl<'a> VolumeStores<'a> {
    /// A route with no store open yet.
    pub(crate) fn new(io: QuarantineIo<'a>, fixed_volume: Option<&Path>) -> Self {
        Self {
            io,
            fixed_volume: fixed_volume.map(Path::to_path_buf),
            stores: Vec::new(),
        }
    } // End of fn new.

    /// The store volume of `path`.
    fn volume_for(&self, path: &Path) -> PathBuf {
        self.fixed_volume
            .clone()
            .unwrap_or_else(|| volume_root_of(path))
    } // End of fn volume_for.

    /// The distinct store volumes of the selected quarantine items.
    fn volumes_of(&self, plan: &ConfirmedPlan) -> Vec<PathBuf> {
        let mut volumes: Vec<PathBuf> = Vec::new();
        let mut keys: Vec<ComparablePath> = Vec::new();
        let quarantined = plan
            .selected_items()
            .filter(|item| item.action == PlanAction::Quarantine);

        for item in quarantined {
            let volume: PathBuf = self.volume_for(&item.path);
            let key = ComparablePath::new(&volume);
            let is_new = !keys.iter().any(|known| known.same_volume(&key));

            if is_new {
                keys.push(key);
                volumes.push(volume);
            } // End of if is_new.
        } // End of for item.

        volumes
    } // End of fn volumes_of.

    /// Commits and drops every store begun so far.
    fn close_begun(&mut self) {
        for (_, store) in &mut self.stores {
            // Best effort: an uncommitted empty session is offered for roll back later, and
            // the begin error already stops every quarantine item of the run.
            let _closed = store.commit();
        } // End of for store.

        self.stores.clear();
    } // End of fn close_begun.
} // End of impl VolumeStores.

impl QuarantineRoute for VolumeStores<'_> {
    fn begin(&mut self, plan: &ConfirmedPlan) -> Result<SessionId, QuarantineError> {
        let volumes: Vec<PathBuf> = self.volumes_of(plan);
        let mut first: Option<SessionId> = None;

        for volume in volumes {
            match begin_store(self.io, &volume, plan) {
                Ok((store, id)) => {
                    first.get_or_insert(id);
                    self.stores.push((ComparablePath::new(&volume), store));
                }
                Err(error) => {
                    self.close_begun();
                    return Err(error);
                }
            } // End of match begin_store.
        } // End of for volume.

        // No selected quarantine item means no session was opened.
        first.ok_or(QuarantineError::NoOpenSession)
    } // End of fn begin.

    fn quarantine(
        &mut self,
        item: &VerifiedItem<'_>,
    ) -> Result<QuarantineReceipt, QuarantineError> {
        let volume = ComparablePath::new(&self.volume_for(&item.item.path));
        let store: Option<&mut QuarantineStore<'_>> = self
            .stores
            .iter_mut()
            .find(|(key, _)| key.same_volume(&volume))
            .map(|(_, store)| store);

        match store {
            Some(store) => store.quarantine(item),
            None => Err(QuarantineError::CrossVolume(item.item.path.clone())),
        } // End of match store.
    } // End of fn quarantine.

    fn commit(&mut self) -> Result<(), QuarantineError> {
        let mut first_error: Option<QuarantineError> = None;

        for (_, store) in &mut self.stores {
            if let Err(error) = store.commit() {
                first_error.get_or_insert(error);
            } // End of if let Err commit.
        } // End of for store.

        first_error.map_or(Ok(()), Err)
    } // End of fn commit.

    fn store_path(&self) -> Option<PathBuf> {
        self.stores.iter().find_map(|(_, store)| store.store_path())
    } // End of fn store_path.
} // End of impl QuarantineRoute for VolumeStores.

/// Opens the store of `volume` and begins its session for `plan`.
fn begin_store<'a>(
    io: QuarantineIo<'a>,
    volume: &Path,
    plan: &ConfirmedPlan,
) -> Result<(QuarantineStore<'a>, SessionId), QuarantineError> {
    let mut store: QuarantineStore<'a> = QuarantineStore::open(volume, io)?;
    let id: SessionId = store.begin(plan)?;

    Ok((store, id))
} // End of fn begin_store.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_formats_known_instants() {
        // 1970-01-01T00:00:00Z and 2024-02-29T12:34:56Z as FILETIME ticks.
        let epoch = FileTime(116_444_736_000_000_000);
        let leap = FileTime(116_444_736_000_000_000 + 1_709_210_096 * 10_000_000);

        assert_eq!(rfc3339(epoch), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(leap), "2024-02-29T12:34:56Z");
        assert_eq!(rfc3339(FileTime(0)), "1970-01-01T00:00:00Z");
    } // End of fn rfc3339_formats_known_instants.

    #[test]
    fn no_elevation_refuses_every_request() {
        let refused = NoElevation.run_elevated(b"x", &CancelToken::new());

        assert!(matches!(refused, Err(error) if error.kind() == OsErrorKind::NeedsElevation));
        assert!(!NoElevation.is_elevated().unwrap());
    } // End of fn no_elevation_refuses_every_request.

    #[test]
    fn session_without_services_is_unavailable() {
        let text = GuiText::en_us().unwrap();
        let session = ActionSession::default();
        let error = session.services_or(&text).unwrap_err();

        assert_eq!(error.message_id, crate::commands::UNAVAILABLE_ID);
    } // End of fn session_without_services_is_unavailable.
} // End of mod tests.

/// The shared fixture of the action-page tests: a sandbox under `CANDOR_TEST_ROOT`, the real
/// Windows file services (identity, walker, moves, free space) confined to it, and fakes for
/// everything that would reach outside it (known folders, Recycle Bin, OS commands, process
/// list, volume identities, recovered-file writer).
#[cfg(all(test, windows))]
#[expect(
    clippy::unwrap_used,
    reason = "fixture helpers outside #[test] functions stop the test on a setup failure"
)]
pub(crate) mod test_rig {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::SystemTime;

    use candor_core::data_location::DataLocation;
    use candor_os::{
        CancelToken, FileTime, OsError, RecycleBinEntry, RecycleBinListing, RecycleBinReader,
        RecycleDataKind, VolumeIdentity, WideText,
    };
    use candor_os_windows::content::WindowsContentReader;
    use candor_os_windows::file_ops::WindowsFileOperations;
    use candor_os_windows::free_space::WindowsFreeSpace;
    use candor_os_windows::identity::WindowsFileIdentity;
    use candor_os_windows::in_use::WindowsInUse;
    use candor_os_windows::sync_root::WindowsSyncRoots;
    use candor_os_windows::walker::WindowsVolumeSource;
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::cleaning::{FakeKnownFolders, FakeRecycleBin, FakeRunner};
    use candor_testkit::fakes::recovery::{
        FakeRecycleBinReader, FakeVolumeIdentity, SandboxRecoveredFiles,
    };
    use candor_testkit::fakes::resources::FakeResources;

    use super::{ActionServices, ActionSession};
    use crate::state::GuiState;
    use crate::text::GuiText;

    /// 100 ns ticks per day.
    pub(crate) const TICKS_PER_DAY: u64 = 864_000_000_000;

    /// A Recycle Bin reader the test can still inspect after the state owns it.
    pub(crate) struct SharedBin(pub(crate) Arc<FakeRecycleBinReader>);

    impl RecycleBinReader for SharedBin {
        fn list(&self, cancel: &CancelToken) -> Result<RecycleBinListing, OsError> {
            self.0.list(cancel)
        } // End of fn list.

        fn undelete(
            &self,
            entry: &RecycleBinEntry,
            original_path: &Path,
            deleted_at: FileTime,
        ) -> Result<(), OsError> {
            self.0.undelete(entry, original_path, deleted_at)
        } // End of fn undelete.
    } // End of impl RecycleBinReader for SharedBin.

    /// Everything one test holds.
    pub(crate) struct Rig {
        /// The sandbox (deleted on drop).
        pub(crate) sandbox: Arc<Sandbox>,
        /// The GUI state over the services.
        pub(crate) state: GuiState,
        /// The fake Recycle Bin reader.
        pub(crate) bin: Arc<FakeRecycleBinReader>,
        /// The fixed clock: 100 days ahead, so new files pass every `older_than_days`.
        pub(crate) now: FileTime,
    } // End of struct Rig.

    impl Rig {
        /// A rig with an empty bin and no volume identities.
        pub(crate) fn new(name: &str) -> Self {
            Self::with(
                name,
                |_| FakeRecycleBinReader::new(),
                FakeVolumeIdentity::new(),
            )
        } // End of fn new.

        /// A rig whose bin `make_bin` fills (it receives the sandbox root and the clock).
        pub(crate) fn with(
            name: &str,
            make_bin: impl FnOnce((&Path, FileTime)) -> FakeRecycleBinReader,
            identity: FakeVolumeIdentity,
        ) -> Self {
            let sandbox = Arc::new(Sandbox::new(name).unwrap());
            let real = FileTime::from_system_time(SystemTime::now()).unwrap();
            let now = FileTime(real.0 + 100 * TICKS_PER_DAY);
            let bin = Arc::new(make_bin((sandbox.path(), now)));
            let services = ActionServices {
                folders: Box::new(FakeKnownFolders::under(sandbox.path())),
                sync_roots: Box::new(WindowsSyncRoots::new()),
                in_use: Box::new(WindowsInUse::new()),
                processes: Box::new(FakeResources::default()),
                identity: Box::new(WindowsFileIdentity::new()),
                free_space: Box::new(WindowsFreeSpace::new()),
                file_ops: Box::new(WindowsFileOperations::new()),
                recycle_bin: Box::new(FakeRecycleBin::default()),
                content: Box::new(WindowsContentReader::new()),
                runner: Box::new(FakeRunner::default()),
                recycle_reader: Box::new(SharedBin(Arc::clone(&bin))),
                volume_identity: Box::new(identity),
                recovered_files: Box::new(SandboxRecoveredFiles::new(Arc::clone(&sandbox))),
                os_build: Some(26_100),
                quarantine_volume: Some(sandbox.path().to_path_buf()),
                clock: Box::new(move || now),
            };
            let data = DataLocation::Portable(sandbox.path().join("data"));
            let state = GuiState::new(
                GuiText::en_us().unwrap(),
                data,
                Box::new(WindowsVolumeSource::new()),
                ActionSession::with_services(services),
            );

            Self {
                sandbox,
                state,
                bin,
                now,
            }
        } // End of fn with.

        /// The user's temporary folder (rule `win.user-temp`, Safe, quarantine).
        pub(crate) fn temp(&self) -> PathBuf {
            self.sandbox.path().join(r"Users\me\AppData\Local\Temp")
        } // End of fn temp.

        /// The user's Downloads folder (rule `downloads.old`, Review, Recycle Bin).
        pub(crate) fn downloads(&self) -> PathBuf {
            self.sandbox.path().join(r"Users\me\Downloads")
        } // End of fn downloads.

        /// The history database of the rig's data folder.
        pub(crate) fn history_path(&self) -> PathBuf {
            self.sandbox.path().join("data").join(super::HISTORY_FILE)
        } // End of fn history_path.
    } // End of impl Rig.

    /// Writes `text` to `path`, creating its folders.
    pub(crate) fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    } // End of fn write.

    /// A v2 `$I` record: version, size, deletion time, name length (with its NUL), UTF-16LE.
    pub(crate) fn info_v2(original: &Path, size: u64, deleted_at: FileTime) -> Vec<u8> {
        let units: Vec<u16> = original
            .to_string_lossy()
            .encode_utf16()
            .chain([0])
            .collect();
        let mut bytes: Vec<u8> = Vec::new();

        bytes.extend_from_slice(&2_u64.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&deleted_at.0.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(units.len()).unwrap().to_le_bytes());
        bytes.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
        bytes
    } // End of fn info_v2.

    /// A bin entry on `drive_root` for `original`, its `$R` data at `data_path`.
    pub(crate) fn bin_entry(
        drive_root: &Path,
        original: &Path,
        data_path: &Path,
        deleted_at: FileTime,
    ) -> RecycleBinEntry {
        let size: u64 = std::fs::metadata(data_path).map_or(0, |meta| meta.len());

        RecycleBinEntry {
            drive_root: drive_root.to_path_buf(),
            sid: WideText::from_str_units("S-1-5-21-1"),
            info_path: data_path.with_extension("info"),
            info_bytes: info_v2(original, size, deleted_at),
            data_path: Some(data_path.to_path_buf()),
            data_kind: Some(RecycleDataKind::File),
        }
    } // End of fn bin_entry.

    /// A volume identity on `disk`.
    pub(crate) fn volume(name: &str, disk: u32) -> VolumeIdentity {
        VolumeIdentity {
            volume_guid_path: WideText::from_str_units(name),
            disk_numbers: vec![disk],
        }
    } // End of fn volume.
} // End of mod test_rig.
