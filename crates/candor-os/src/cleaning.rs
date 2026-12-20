//! OS-neutral traits and types for cleaning (part B), quarantine and undo (H.1) and elevation.
//!
//! Every trait here is injected into `candor-core`, so core logic is tested against the fakes in
//! `candor-testkit` and never sees the real profile, the real Recycle Bin or a real OS tool:
//!
//! - [`KnownFolders`]: known folders and environment variables (rule roots such as
//!   `{env:TEMP}` or `{known:Downloads}`).
//! - [`FileIdentity`]: a path's [`FileIdentityInfo`] read by handle without following a reparse
//!   point; the executor compares it with the confirmed plan right before each side effect.
//! - [`InUseProbe`]: the processes using a file (Restart Manager on Windows); used files are
//!   skipped, never closed.
//! - [`SyncRootProbe`]: the cloud provider syncing a path (spec rule 7).
//! - [`FreeSpaceProbe`]: free space before and after each cleanup (spec rule 10).
//! - [`FileOperations`]: the side effects of quarantine, restore and purge.
//! - [`RecycleBin`]: send to the Recycle Bin and read its usage.
//! - [`OsCommandRunner`]: run one OS tool from the closed [`SystemProgram`] set with exact
//!   arguments.
//! - [`Elevation`]: whether the process is elevated, and one request/response exchange with the
//!   one-shot elevated helper.
//!
//! Contract for every implementation: nothing here hydrates a cloud placeholder, follows a
//! reparse point when acting on a path, or asks for administrator rights except
//! [`Elevation::run_elevated`], which the caller invokes only after showing the reason.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::OsError;
use crate::storage::{FileAttributes, FileKey, FileTime, ReparseTag, Timestamps};

/// A folder whose location the OS knows (`SHGetKnownFolderPath` on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum KnownFolder {
    /// The current user's profile folder.
    Profile,
    /// The current user's local application data (`%LOCALAPPDATA%`).
    LocalAppData,
    /// The current user's roaming application data (`%APPDATA%`).
    RoamingAppData,
    /// Per-user installed programs (`%LOCALAPPDATA%\Programs`).
    UserPrograms,
    /// The current user's Downloads folder.
    Downloads,
    /// The current user's temporary folder (`%TEMP%`).
    Temp,
    /// The Windows folder (`%SystemRoot%`).
    Windows,
    /// The 64-bit Program Files folder.
    ProgramFiles,
    /// The 32-bit Program Files folder on 64-bit Windows.
    ProgramFilesX86,
    /// Machine-wide program data (`%ProgramData%`).
    ProgramData,
    /// The folder that holds every user profile (`C:\Users`).
    UserProfiles,
} // End of enum KnownFolder.

/// Resolves known folders and environment variables.
///
/// Contract: read-only; an unknown folder or variable is an error or `None`, never a guess.
pub trait KnownFolders: Send + Sync {
    /// The absolute path of `folder`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ResolveKnownFolder` when the OS cannot resolve it.
    fn path(&self, folder: KnownFolder) -> Result<PathBuf, OsError>;

    /// The value of the environment variable `name`, or `None` when it is not set.
    fn env_var(&self, name: &OsStr) -> Option<OsString>;
} // End of trait KnownFolders.

/// What a handle opened on a path (never following a reparse point) says about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentityInfo {
    /// The file key (volume serial plus 128-bit file id).
    pub key: FileKey,
    /// The final path of the opened object, with every parent junction resolved
    /// (`GetFinalPathNameByHandleW`); protected-path checks run on this path.
    pub final_path: PathBuf,
    /// Number of hard links.
    pub link_count: u32,
    /// Attribute bits.
    pub attributes: FileAttributes,
    /// The reparse tag when the object is a reparse point.
    pub reparse_tag: Option<ReparseTag>,
    /// Logical size in bytes.
    pub logical_size: u64,
    /// Allocated size in bytes, when known (unknown is charged the logical size).
    pub allocated_size: Option<u64>,
    /// Created, last-write and last-access times.
    pub times: Timestamps,
} // End of struct FileIdentityInfo.

/// Reads a path's identity by handle.
///
/// Contract: open with no content access and without following a reparse point (on Windows
/// `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, freezing last access); never
/// hydrate a cloud placeholder.
pub trait FileIdentity: Send + Sync {
    /// Identifies `path`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `IdentifyFile`, for example `NotFound` or `AccessDenied`.
    fn identify(&self, path: &Path) -> Result<FileIdentityInfo, OsError>;
} // End of trait FileIdentity.

/// A process that holds a file open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessUse {
    /// The process id.
    pub pid: u32,
    /// The process start time; with the pid it names one process (pids are reused).
    pub start_time: FileTime,
    /// The application's display name, as the OS reports it.
    pub name: String,
} // End of struct ProcessUse.

/// Finds the processes using a file.
///
/// Contract: query only; never close, restart or shut down a process (`RmShutdown` is never
/// called on Windows).
pub trait InUseProbe: Send + Sync {
    /// The processes that hold `path` open; empty when none.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryFilesInUse`; kind `Cancelled` when `cancel` fired.
    fn users_of(&self, path: &Path, cancel: &CancelToken) -> Result<Vec<ProcessUse>, OsError>;
} // End of trait InUseProbe.

/// The cloud provider that syncs a folder.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyncProvider {
    /// The provider's display name (for example "OneDrive").
    pub name: String,
} // End of struct SyncProvider.

/// Finds whether a path is under a cloud sync root.
///
/// Contract: opens no file content, so nothing is downloaded. Implementations may cache per
/// folder.
pub trait SyncRootProbe: Send + Sync {
    /// The provider syncing `path`, or `None` when it is not under a registered sync root.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QuerySyncRoot` when the answer is unknown.
    fn sync_provider(&self, path: &Path) -> Result<Option<SyncProvider>, OsError>;
} // End of trait SyncRootProbe.

/// One free-space reading of a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeSpace {
    /// The volume's root path (for example `D:\`).
    pub volume_root: PathBuf,
    /// Total free bytes on the volume (`lpTotalNumberOfFreeBytes`).
    pub free_bytes: u64,
    /// Free bytes available to the caller (lower under quotas).
    pub caller_free_bytes: u64,
    /// Total size of the volume in bytes.
    pub total_bytes: u64,
    /// When the reading was taken.
    pub taken_at: FileTime,
} // End of struct FreeSpace.

/// Reads free space (spec rule 10: measure before and after).
pub trait FreeSpaceProbe: Send + Sync {
    /// The free space of the volume holding `path`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryFreeSpace`.
    fn free_space(&self, path: &Path) -> Result<FreeSpace, OsError>;
} // End of trait FreeSpaceProbe.

/// One alternate data stream of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamInfo {
    /// The stream name as the OS reports it (for example `:Zone.Identifier:$DATA`).
    pub name: OsString,
    /// The stream size in bytes.
    pub size: u64,
} // End of struct StreamInfo.

/// Everything quarantine records about a file before moving it, and restore writes back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedMetadata {
    /// The identity read by handle (key, size, times, attributes, links, reparse tag).
    pub identity: FileIdentityInfo,
    /// Owner, group and DACL as SDDL; `None` when the file system has no security.
    pub sddl: Option<String>,
    /// True when the SACL was captured too (only when elevated).
    pub sacl_captured: bool,
    /// Alternate data streams (the unnamed data stream is not listed).
    pub streams: Vec<StreamInfo>,
} // End of struct CapturedMetadata.

/// Which parts of the metadata a restore wrote back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MetadataApplied {
    /// Created, last-write and last-access times were set.
    pub times: bool,
    /// Attributes were set.
    pub attributes: bool,
    /// The DACL was set.
    pub dacl: bool,
    /// The owner was set (needs the owner SID in the token or a privilege).
    pub owner: bool,
} // End of struct MetadataApplied.

/// The side effects of quarantine, restore and purge.
///
/// Contract: every method acts on the path given, never following a reparse point at the last
/// component (a link is moved or deleted as itself, never its target); moves stay on one volume
/// and are written through to disk before returning.
pub trait FileOperations: Send + Sync {
    /// Captures `path`'s identity, SDDL and streams without reading its content.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `CaptureMetadata`.
    fn capture(&self, path: &Path) -> Result<CapturedMetadata, OsError>;

    /// Renames `from` to `to` on the same volume, written through; fails when `to` exists or
    /// the volumes differ (never copies and deletes).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `MoveFile`.
    fn rename_same_volume(&self, from: &Path, to: &Path) -> Result<(), OsError>;

    /// Copies `from` to the new path `to`, streams included (restore as copy).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `CopyFile`; fails when `to` exists.
    fn copy_new(&self, from: &Path, to: &Path) -> Result<(), OsError>;

    /// Writes back times, attributes and DACL (and owner when allowed) from `metadata`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ApplyMetadata`.
    fn apply_metadata(
        &self,
        path: &Path,
        metadata: &CapturedMetadata,
    ) -> Result<MetadataApplied, OsError>;

    /// Creates a hidden folder that only the current user and SYSTEM can open (the quarantine
    /// store), with its missing parents.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `CreateDirectory`.
    fn create_private_dir(&self, path: &Path) -> Result<(), OsError>;

    /// Deletes one file or empty folder permanently (purge, or the separate permanent choice).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `DeleteFile`.
    fn delete_permanently(&self, path: &Path) -> Result<(), OsError>;
} // End of trait FileOperations.

/// The Recycle Bin's size and item count on one drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecycleBinUsage {
    /// Total bytes held.
    pub bytes: u64,
    /// Number of items.
    pub items: u64,
} // End of struct RecycleBinUsage.

/// Sends files to the Recycle Bin and reads its usage.
///
/// Contract: [`RecycleBin::recycle`] never deletes permanently; when the OS cannot recycle
/// (for example a network share) it fails instead (Windows: `ITransferSource::RecycleItem`,
/// never `IFileOperation::DeleteItem`).
pub trait RecycleBin: Send + Sync {
    /// Moves `path` to the Recycle Bin.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RecycleFile`; kind `Unsupported` when the volume has no
    /// Recycle Bin.
    fn recycle(&self, path: &Path) -> Result<(), OsError>;

    /// The Recycle Bin's usage on the drive whose root is `drive_root`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryRecycleBin`.
    fn usage(&self, drive_root: &Path) -> Result<RecycleBinUsage, OsError>;
} // End of trait RecycleBin.

/// The closed set of OS tools Candor may run; each is started by its absolute path under
/// `%SystemRoot%`, never through a shell or `PATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SystemProgram {
    /// `System32\Dism.exe`.
    Dism,
    /// `System32\cleanmgr.exe`.
    Cleanmgr,
    /// `System32\vssadmin.exe`.
    Vssadmin,
    /// `System32\powercfg.exe`.
    Powercfg,
    /// `System32\WindowsPowerShell\v1.0\powershell.exe` (Delivery Optimization cmdlet only).
    WindowsPowerShell,
    /// `System32\chkdsk.exe` (`/scan` only, through the elevated helper).
    Chkdsk,
    /// `System32\manage-bde.exe` (`-status` only, report only).
    ManageBde,
    /// `System32\fsutil.exe` (`behavior query DisableDeleteNotify` only).
    Fsutil,
} // End of enum SystemProgram.

impl SystemProgram {
    /// The program's path relative to `%SystemRoot%`.
    #[must_use]
    pub fn relative_path(self) -> &'static str {
        match self {
            Self::Dism => r"System32\Dism.exe",
            Self::Cleanmgr => r"System32\cleanmgr.exe",
            Self::Vssadmin => r"System32\vssadmin.exe",
            Self::Powercfg => r"System32\powercfg.exe",
            Self::WindowsPowerShell => r"System32\WindowsPowerShell\v1.0\powershell.exe",
            Self::Chkdsk => r"System32\chkdsk.exe",
            Self::ManageBde => r"System32\manage-bde.exe",
            Self::Fsutil => r"System32\fsutil.exe",
        } // End of match self.
    } // End of fn relative_path.
} // End of impl SystemProgram.

/// One OS tool invocation with its exact arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OsCommand {
    /// The program, from the closed set.
    pub program: SystemProgram,
    /// The exact arguments, passed one by one (never through a shell).
    pub args: Vec<OsString>,
} // End of struct OsCommand.

/// What an OS tool returned.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CommandOutput {
    /// The exit code.
    pub exit_code: i32,
    /// Standard output, as bytes (the console code page decides its encoding).
    pub stdout: Vec<u8>,
    /// Standard error, as bytes.
    pub stderr: Vec<u8>,
} // End of struct CommandOutput.

/// Runs OS tools.
///
/// Contract: resolve [`SystemProgram::relative_path`] under the real `%SystemRoot%`, pass the
/// arguments one by one, never elevate (elevated runs go through [`Elevation`]), and stop the
/// child when `cancel` fires.
pub trait OsCommandRunner: Send + Sync {
    /// Runs `command` and waits for it.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand` when the program cannot start or is cancelled;
    /// a non-zero exit code is not an error here.
    fn run(&self, command: &OsCommand, cancel: &CancelToken) -> Result<CommandOutput, OsError>;
} // End of trait OsCommandRunner.

/// Elevation state and the one-shot exchange with the elevated helper.
///
/// The request and response are opaque bytes here; `candor-core` defines the typed,
/// size-limited protocol.
pub trait Elevation: Send + Sync {
    /// True when the current process already runs elevated.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `Elevate` when the token cannot be read.
    fn is_elevated(&self) -> Result<bool, OsError>;

    /// Starts the elevated helper (one UAC prompt), sends `request` over a private named pipe,
    /// and returns the helper's one response. Callers show the operation and its reason first.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `Elevate` (the user declined, the helper failed) or `PipeIo`.
    fn run_elevated(&self, request: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, OsError>;
} // End of trait Elevation.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_program_lives_under_system32() {
        let programs: [SystemProgram; 5] = [
            SystemProgram::Dism,
            SystemProgram::Cleanmgr,
            SystemProgram::Vssadmin,
            SystemProgram::Powercfg,
            SystemProgram::WindowsPowerShell,
        ];

        for program in programs {
            assert!(program.relative_path().starts_with(r"System32\"));
        } // End of for program.
    } // End of fn every_program_lives_under_system32.

    #[test]
    fn known_folder_serializes_in_kebab_case() {
        let text: String = serde_json::to_string(&KnownFolder::LocalAppData).unwrap();

        assert_eq!(text, "\"local-app-data\"");
    } // End of fn known_folder_serializes_in_kebab_case.
} // End of mod tests.
