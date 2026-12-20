//! The Phase 2 commands over any implementation of the `candor-os` traits: the composition
//! root (`main.rs`) passes the Windows ones, tests pass fakes.
//!
//! - [`clean`]: `clean plan` (the dry run, saved by id) and `clean run` (a saved plan confirmed
//!   by its hash, then history, audit, reports and decision logs).
//! - [`undo`]: `undo list|show|restore` and `quarantine purge`.
//! - [`records`]: `history`, `report`, `exclude` and `audit verify`.

pub mod clean;
pub mod records;
pub mod undo;
pub mod volume_stores;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::cleaning::{ExclusionList, ProtectedPaths};
use candor_core::history::{HistoryFilter, HistoryKind, HistoryRecord, HistoryStore};
use candor_core::quarantine::{FsJournal, NoObserver, QuarantineIo, SystemClock};
use candor_os::cleaning::{
    Elevation, FileIdentity, FileOperations, FreeSpaceProbe, InUseProbe, KnownFolder, KnownFolders,
    OsCommandRunner, RecycleBin, SyncRootProbe,
};
use candor_os::{CancelToken, ContentReader, FileTime, ResourceProbe, VolumeSource};

use crate::care_args::CareCommand;
use crate::data_dir::DataDir;
use crate::error::CliError;
use crate::i18n::Localizer;

/// The built-in rule file, embedded so the program needs no file beside it.
pub const BUILT_IN_RULES: &str = include_str!("../../../rules/windows-core.toml");

/// Every OS service the Phase 2 commands use.
#[derive(Clone, Copy)]
pub struct CareSystem<'a> {
    /// The directory walker.
    pub volume: &'a dyn VolumeSource,
    /// Known folders and environment variables.
    pub folders: &'a dyn KnownFolders,
    /// The cloud sync-root probe.
    pub sync_roots: &'a dyn SyncRootProbe,
    /// The files-in-use probe.
    pub in_use: &'a dyn InUseProbe,
    /// The process listing.
    pub processes: &'a dyn ResourceProbe,
    /// Identity by handle.
    pub identity: &'a dyn FileIdentity,
    /// Free space per volume.
    pub free_space: &'a dyn FreeSpaceProbe,
    /// Moves, copies, metadata and deletes.
    pub file_ops: &'a dyn FileOperations,
    /// The Recycle Bin.
    pub recycle_bin: &'a dyn RecycleBin,
    /// Content reads for hashing.
    pub content: &'a dyn ContentReader,
    /// The fixed-catalogue OS command runner.
    pub runner: &'a dyn OsCommandRunner,
    /// The elevated helper (used only after `--allow-admin`).
    pub elevation: &'a dyn Elevation,
    /// The Windows build number, when known.
    pub os_build: Option<u32>,
    /// The volume root whose `.candor-quarantine` store is used; `None` (the program) means
    /// the volume of the quarantined items, so a quarantine is a move, never a copy. Tests
    /// point it at a sandbox folder.
    pub quarantine_volume: Option<&'a Path>,
} // End of struct CareSystem.

impl std::fmt::Debug for CareSystem<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CareSystem")
    } // End of fn fmt.
} // End of impl std::fmt::Debug for CareSystem.

/// The front-end side of a command: text, data folder, cancellation, clock and outputs.
pub struct CareContext<'a> {
    /// The Fluent localizer.
    pub localizer: &'a Localizer,
    /// Candor's data folder.
    pub data: &'a DataDir,
    /// Ctrl+C.
    pub cancel: &'a CancelToken,
    /// The clock.
    pub now: &'a dyn Fn() -> FileTime,
    /// Standard output (the result).
    pub out: &'a mut dyn Write,
    /// Standard error (notices printed before an action, such as an elevation reason).
    pub notices: &'a mut dyn Write,
} // End of struct CareContext.

impl std::fmt::Debug for CareContext<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CareContext")
            .field("data", &self.data)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl std::fmt::Debug for CareContext.

/// How a command ended (the binary turns it into the exit code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    /// Everything asked was done (or, for a dry run, shown).
    Done,
    /// The command finished, but some items failed or a check found problems.
    Problems,
    /// Ctrl+C stopped it; what was done is recorded.
    Cancelled,
} // End of enum Finish.

/// Runs one Phase 2 command.
///
/// # Errors
///
/// The [`CliError`] that stopped the command (rendered through its Fluent message).
pub fn run_care(
    command: &CareCommand,
    system: CareSystem<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    match command {
        CareCommand::CleanPlan(args) => clean::plan(args, system, context),
        CareCommand::CleanRun(args) => clean::run(args, system, context),
        CareCommand::UndoList(args) => undo::list(args, system, context),
        CareCommand::UndoShow(args) => undo::show(args, system, context),
        CareCommand::UndoRestore(args) => undo::restore(args, system, context),
        CareCommand::UndoRecover(args) => undo::recover(args, system, context),
        CareCommand::Purge(args) => undo::purge(args, system, context),
        CareCommand::History(args) => records::history(args, context),
        CareCommand::Report(args) => records::report(args, context),
        CareCommand::Exclude(args) => records::exclude(args, context),
        CareCommand::AuditVerify(args) => records::audit_verify(args, context),
    } // End of match command.
} // End of fn run_care.

/// The exclusion list from the data folder (empty when the file does not exist yet).
///
/// # Errors
///
/// [`CliError::ReadFile`] and the parse error of a malformed file.
pub fn load_exclusions(data: &DataDir) -> Result<ExclusionList, CliError> {
    let path: PathBuf = data.exclusions();
    let text: Option<String> = read_optional(&path)?;
    let list: ExclusionList = match text {
        Some(content) => ExclusionList::from_toml(&content)?,
        None => ExclusionList::default(),
    }; // End of match text.

    Ok(list)
} // End of fn load_exclusions.

/// The protected-path policy: the core's cleaning policy ([`ProtectedPaths::for_cleaning`]).
///
/// # Errors
///
/// The plan error when a protected known folder cannot be resolved.
pub fn protected_paths(folders: &dyn KnownFolders) -> Result<ProtectedPaths, CliError> {
    let protected: ProtectedPaths = ProtectedPaths::for_cleaning(folders)?;

    Ok(protected)
} // End of fn protected_paths.

/// The root of the volume holding `path` (`C:\` for `C:\Users\x`).
#[must_use]
pub fn volume_root_of(path: &Path) -> PathBuf {
    path.ancestors()
        .last()
        .map_or_else(|| path.to_path_buf(), Path::to_path_buf)
} // End of fn volume_root_of.

/// The default store volume: the override of `system`, else the volume of the user's profile
/// data (`%LOCALAPPDATA%`), one of the volumes searched for quarantine sessions.
///
/// # Errors
///
/// The OS error when the known folder cannot be resolved.
pub fn default_store_volume(system: &CareSystem<'_>) -> Result<PathBuf, CliError> {
    if let Some(volume) = system.quarantine_volume {
        return Ok(volume.to_path_buf());
    } // End of if let volume.

    let local: PathBuf = system.folders.path(KnownFolder::LocalAppData)?;

    Ok(volume_root_of(&local))
} // End of fn default_store_volume.

/// The quarantine services over `system`.
#[must_use]
pub fn quarantine_io<'a>(system: &CareSystem<'a>) -> QuarantineIo<'a> {
    QuarantineIo {
        files: system.file_ops,
        identity: system.identity,
        content: system.content,
        listing: system.volume,
        journal: &FsJournal,
        clock: &SystemClock,
        observer: &NoObserver,
    }
} // End of fn quarantine_io.

/// Opens the history database only when it exists (read-only commands never create it).
///
/// # Errors
///
/// The history error when the file exists but cannot be opened or is newer.
pub fn existing_history(data: &DataDir) -> Result<Option<HistoryStore>, CliError> {
    let path: PathBuf = data.history();
    let exists: bool = path
        .try_exists()
        .map_err(|source| CliError::read_file(&path, source))?;
    let store: Option<HistoryStore> = if exists {
        Some(HistoryStore::open(&path)?)
    } else {
        None
    }; // End of if exists.

    Ok(store)
} // End of fn existing_history.

/// Opens (or creates) the history database.
///
/// # Errors
///
/// [`CliError::WriteFile`] when the data folder cannot be created; history errors.
pub fn open_history(data: &DataDir) -> Result<HistoryStore, CliError> {
    ensure_dir(data.root())?;

    let path: PathBuf = data.history();

    Ok(HistoryStore::open(&path)?)
} // End of fn open_history.

/// The history records, oldest first (none when there is no database yet).
///
/// # Errors
///
/// History errors.
pub fn history_records(
    data: &DataDir,
    kind: Option<HistoryKind>,
) -> Result<Vec<HistoryRecord>, CliError> {
    let filter = HistoryFilter {
        kind,
        ..HistoryFilter::default()
    };
    let records: Vec<HistoryRecord> = match existing_history(data)? {
        Some(store) => store.list(&filter)?,
        None => Vec::new(),
    }; // End of match existing_history.

    Ok(records)
} // End of fn history_records.

/// The volumes to search for quarantine sessions: those given, those of past cleanups, and
/// the default store volume when none was given. Duplicates (any spelling) are dropped.
///
/// # Errors
///
/// History errors, and the known-folder error when no volume was given.
pub fn session_volumes(
    given: &[PathBuf],
    data: &DataDir,
    system: &CareSystem<'_>,
) -> Result<Vec<PathBuf>, CliError> {
    let mut candidates: Vec<PathBuf> = given.to_vec();
    let is_none_given = given.is_empty();

    if is_none_given {
        candidates.push(default_store_volume(system)?);
    } // End of if is_none_given.

    for record in history_records(data, Some(HistoryKind::Cleanup))? {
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
} // End of fn session_volumes.

/// Reads `path`, `None` when it does not exist.
///
/// # Errors
///
/// [`CliError::ReadFile`] for any other failure.
pub fn read_optional(path: &Path) -> Result<Option<String>, CliError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if is_not_found(&error) => Ok(None),
        Err(error) => Err(CliError::read_file(path, error)),
    } // End of match read_to_string.
} // End of fn read_optional.

/// Whether `error` means the file does not exist.
fn is_not_found(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
} // End of fn is_not_found.

/// Creates `dir` and its parents.
///
/// # Errors
///
/// [`CliError::WriteFile`].
pub fn ensure_dir(dir: &Path) -> Result<(), CliError> {
    std::fs::create_dir_all(dir).map_err(|source| CliError::write_file(dir, source))
} // End of fn ensure_dir.

/// Writes `text` to `path`, creating its folder.
///
/// # Errors
///
/// [`CliError::WriteFile`].
pub fn write_file(path: &Path, text: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    } // End of if let parent.

    std::fs::write(path, text).map_err(|source| CliError::write_file(path, source))
} // End of fn write_file.

/// Writes `text` and a line end to standard output.
///
/// # Errors
///
/// [`CliError::Output`].
pub fn emit(out: &mut dyn Write, text: &str) -> Result<(), CliError> {
    out.write_all(text.as_bytes())?;

    let needs_newline = !text.ends_with('\n');

    if needs_newline {
        out.write_all(b"\n")?;
    } // End of if needs_newline.

    out.flush()?;
    Ok(())
} // End of fn emit.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_root_is_the_first_ancestor() {
        assert_eq!(
            volume_root_of(Path::new(r"C:\Users\x\AppData")),
            Path::new(r"C:\")
        );
        assert_eq!(volume_root_of(Path::new(r"D:\")), Path::new(r"D:\"));
    } // End of fn volume_root_is_the_first_ancestor.

    #[test]
    fn built_in_rules_load() {
        let rules = candor_rules::load_rule_set(BUILT_IN_RULES).unwrap();

        assert!(rules.rule("win.user-temp").is_some());
    } // End of fn built_in_rules_load.
} // End of mod tests.
