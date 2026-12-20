//! The typed error every candor-os trait returns.
//!
//! An [`OsError`] always says which operation failed ([`OsOperation`]), on what
//! ([`OsTarget`]: a path, a process, a file key, a volume or the system), the portable failure
//! class ([`OsErrorKind`]), the raw OS code when there is one, and the underlying I/O error as
//! its source. Core code maps the kind to a scan issue or a skipped process; it never needs
//! the raw code to decide what to do.

use std::fmt;
use std::path::PathBuf;

use crate::message::{Message, ToMessage};
use crate::storage::FileKey;

/// The operation that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OsOperation {
    /// Listing the mounted volumes.
    ListVolumes,
    /// Reading one volume's properties.
    ReadVolume,
    /// Enumerating one directory.
    ReadDirectory,
    /// Reading one entry's metadata.
    ReadMetadata,
    /// Opening a file to read its content.
    OpenContent,
    /// Reading a byte range of a file.
    ReadContent,
    /// Checking whether a path exists.
    ProbePath,
    /// Listing the running processes.
    ListProcesses,
    /// Opening one process for queries.
    OpenProcess,
    /// Reading one process's memory counters.
    QueryMemory,
    /// Reading one process's CPU times.
    QueryCpuTimes,
    /// Reading one process's I/O counters.
    QueryIoCounters,
    /// Reading one process's image path or package identity.
    QueryProcessIdentity,
    /// Listing the TCP and UDP endpoints.
    ListConnections,
    /// Reading GPU performance counters.
    ReadGpuCounters,
    /// Listing services and their host processes.
    ListServices,
    /// Reading system-wide memory and CPU totals.
    ReadSystemTotals,
    /// Changing the current process's or thread's scheduling priority.
    SetPriority,
    /// Applying resource limits to the current process.
    ApplyLimits,
    /// Resolving a known folder or an environment variable.
    ResolveKnownFolder,
    /// Opening a path, without following a reparse point, to read its identity.
    IdentifyFile,
    /// Asking the Restart Manager which processes use a file.
    QueryFilesInUse,
    /// Asking the Cloud Files API whether a path is under a sync root.
    QuerySyncRoot,
    /// Reading a volume's free space.
    QueryFreeSpace,
    /// Reading a file's security descriptor, streams, times and attributes.
    CaptureMetadata,
    /// Renaming a file within its volume (quarantine in, restore out).
    MoveFile,
    /// Copying a file (restore as copy).
    CopyFile,
    /// Writing back times, attributes or a security descriptor.
    ApplyMetadata,
    /// Deleting a file permanently (purge or the separate permanent choice).
    DeleteFile,
    /// Creating a folder (the quarantine store).
    CreateDirectory,
    /// Sending a file to the Recycle Bin.
    RecycleFile,
    /// Reading the Recycle Bin's size and item count.
    QueryRecycleBin,
    /// Emptying the Recycle Bin of one drive.
    EmptyRecycleBin,
    /// Running an operating-system tool by absolute path.
    RunCommand,
    /// Starting the elevated helper or talking to it.
    Elevate,
    /// Creating, connecting, reading or writing the helper's named pipe.
    PipeIo,
    /// Listing Run, RunOnce and Startup-folder entries.
    ListStartupEntries,
    /// Reading a `StartupApproved` value.
    ReadStartupApproved,
    /// Writing or deleting a `StartupApproved` value.
    WriteStartupApproved,
    /// Reading a browser profile file.
    ReadBrowserProfile,
    /// Reading boot-time events from the event log.
    ReadBootEvents,
    /// Reading a service's configuration.
    ReadServiceConfig,
    /// Changing a service's start configuration.
    ChangeServiceConfig,
    /// Listing scheduled tasks or reading one.
    ListTasks,
    /// Enabling or disabling a scheduled task.
    ChangeTask,
    /// Registering or deleting one of Candor's own tasks.
    RegisterTask,
    /// Checking a file's signature.
    VerifySignature,
    /// Listing installed programs, MSI products or packages.
    ListInstalledSoftware,
    /// Reading UserAssist values.
    ReadUserAssist,
    /// Starting a program's uninstaller.
    StartUninstaller,
    /// Listing physical drives and their properties.
    ListDrives,
    /// Reading a drive's health log, temperature or S.M.A.R.T. data.
    QueryDriveHealth,
    /// Reading the power source and battery information.
    QueryBattery,
    /// Reading a live volume's sectors read-only (part H.2.5, A10).
    ReadRawVolume,
    /// Reading a raw `.img` or `.dd` image file.
    ReadDiskImage,
    /// Resolving a path's volume GUID and disk numbers (destination check).
    QueryVolumeIdentity,
    /// Listing `$Recycle.Bin` SID folders and their `$I`/`$R` pairs.
    ListRecycleBin,
    /// Restoring a Recycle Bin item through the shell's undelete verb.
    RestoreFromRecycleBin,
    /// Listing Volume Shadow Copy snapshots.
    ListShadowCopies,
    /// Copying a file out of a shadow copy.
    CopyFromShadowCopy,
    /// Attaching or detaching a VHD or VHDX read-only.
    AttachVirtualDisk,
    /// Writing a recovered file to the confirmed destination.
    WriteRecoveredFile,
    /// Reading the NTFS master file table for the fast scan (A10).
    ReadMft,
    /// Opening a browser's own clear-data page (part G).
    OpenBrowserPage,
    /// Clearing the shell's recent-documents list (part G).
    ClearRecentDocuments,
    /// Clearing one application's Jump Lists (part G).
    ClearJumpLists,
    /// Overwriting a file's content in place before removal (part G, hard disks only).
    OverwriteFile,
} // End of enum OsOperation.

impl OsOperation {
    /// A short lowercase description used in error messages and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ListVolumes => "list volumes",
            Self::ReadVolume => "read volume",
            Self::ReadDirectory => "read directory",
            Self::ReadMetadata => "read metadata",
            Self::OpenContent => "open content",
            Self::ReadContent => "read content",
            Self::ProbePath => "probe path",
            Self::ListProcesses => "list processes",
            Self::OpenProcess => "open process",
            Self::QueryMemory => "query memory",
            Self::QueryCpuTimes => "query cpu times",
            Self::QueryIoCounters => "query i/o counters",
            Self::QueryProcessIdentity => "query process identity",
            Self::ListConnections => "list connections",
            Self::ReadGpuCounters => "read gpu counters",
            Self::ListServices => "list services",
            Self::ReadSystemTotals => "read system totals",
            Self::SetPriority => "set priority",
            Self::ApplyLimits => "apply limits",
            Self::ResolveKnownFolder => "resolve known folder",
            Self::IdentifyFile => "identify file",
            Self::QueryFilesInUse => "query files in use",
            Self::QuerySyncRoot => "query sync root",
            Self::QueryFreeSpace => "query free space",
            Self::CaptureMetadata => "capture metadata",
            Self::MoveFile => "move file",
            Self::CopyFile => "copy file",
            Self::ApplyMetadata => "apply metadata",
            Self::DeleteFile => "delete file",
            Self::CreateDirectory => "create directory",
            Self::RecycleFile => "recycle file",
            Self::QueryRecycleBin => "query recycle bin",
            Self::EmptyRecycleBin => "empty recycle bin",
            Self::RunCommand => "run command",
            Self::Elevate => "elevate",
            Self::PipeIo => "pipe i/o",
            Self::ListStartupEntries => "list startup entries",
            Self::ReadStartupApproved => "read startup approval",
            Self::WriteStartupApproved => "write startup approval",
            Self::ReadBrowserProfile => "read browser profile",
            Self::ReadBootEvents => "read boot events",
            Self::ReadServiceConfig => "read service config",
            Self::ChangeServiceConfig => "change service config",
            Self::ListTasks => "list tasks",
            Self::ChangeTask => "change task",
            Self::RegisterTask => "register task",
            Self::VerifySignature => "verify signature",
            Self::ListInstalledSoftware => "list installed software",
            Self::ReadUserAssist => "read user assist",
            Self::StartUninstaller => "start uninstaller",
            Self::ListDrives => "list drives",
            Self::QueryDriveHealth => "query drive health",
            Self::QueryBattery => "query battery",
            Self::ReadRawVolume => "read raw volume",
            Self::ReadDiskImage => "read disk image",
            Self::QueryVolumeIdentity => "query volume identity",
            Self::ListRecycleBin => "list recycle bin",
            Self::RestoreFromRecycleBin => "restore from recycle bin",
            Self::ListShadowCopies => "list shadow copies",
            Self::CopyFromShadowCopy => "copy from shadow copy",
            Self::AttachVirtualDisk => "attach virtual disk",
            Self::WriteRecoveredFile => "write recovered file",
            Self::ReadMft => "read mft",
            Self::OpenBrowserPage => "open browser page",
            Self::ClearRecentDocuments => "clear recent documents",
            Self::ClearJumpLists => "clear jump lists",
            Self::OverwriteFile => "overwrite file",
        } // End of match self.
    } // End of fn as_str.
} // End of impl OsOperation.

impl fmt::Display for OsOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    } // End of fn fmt.
} // End of impl fmt::Display for OsOperation.

/// What the failed operation was acting on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OsTarget {
    /// The whole system, or nothing more specific.
    System,
    /// A file-system path.
    Path(PathBuf),
    /// A file identified by its key.
    File(FileKey),
    /// A process id.
    Process(u32),
    /// A volume, by its GUID path or mount point.
    Volume(String),
    /// A registry key or value, as `HIVE\key[\value]` display text.
    Registry(String),
    /// A service, by its name.
    Service(String),
    /// A scheduled task, by its path.
    Task(String),
    /// A physical drive number.
    Drive(u32),
} // End of enum OsTarget.

impl fmt::Display for OsTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => formatter.write_str("the system"),
            Self::Path(path) => write!(formatter, "{}", path.display()),
            Self::File(key) => write!(formatter, "{key}"),
            Self::Process(pid) => write!(formatter, "process {pid}"),
            Self::Volume(volume) => write!(formatter, "volume {volume}"),
            Self::Registry(key) => write!(formatter, "registry {key}"),
            Self::Service(name) => write!(formatter, "service {name}"),
            Self::Task(path) => write!(formatter, "task {path}"),
            Self::Drive(number) => write!(formatter, "drive {number}"),
        } // End of match self.
    } // End of fn fmt.
} // End of impl fmt::Display for OsTarget.

/// The portable class of a failure; core decisions depend on this, never on raw codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OsErrorKind {
    /// The caller lacks the rights (for example, a deny ACE or a protected process).
    AccessDenied,
    /// Another process holds the file open in a way that blocks this access.
    SharingViolation,
    /// The path, file or process does not exist (any more).
    NotFound,
    /// The path is longer than the OS accepts even with long-path syntax.
    PathTooLong,
    /// The file is a cloud placeholder whose content is not on this PC; reading it would
    /// download it, so the operation was refused.
    CloudNotExpanded,
    /// The entry is a reparse point that the link policy does not follow.
    ReparseNotFollowed,
    /// The process exited while it was being queried.
    ProcessGone,
    /// The OS, the file system or this build does not offer the capability.
    Unsupported,
    /// The operation needs administrator rights, which default commands never request.
    NeedsElevation,
    /// The caller cancelled the operation.
    Cancelled,
    /// Data returned by the OS did not have the expected shape.
    InvalidData,
    /// The entry was read, but its last-access time could not be protected (the caller may
    /// not write its attributes), so the OS may have updated it.
    LastAccessNotSuppressed,
    /// Any other failure; the raw OS code says more.
    Other,
} // End of enum OsErrorKind.

impl OsErrorKind {
    /// A short lowercase description used in error messages and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessDenied => "access denied",
            Self::SharingViolation => "sharing violation",
            Self::NotFound => "not found",
            Self::PathTooLong => "path too long",
            Self::CloudNotExpanded => "cloud file not downloaded",
            Self::ReparseNotFollowed => "reparse point not followed",
            Self::ProcessGone => "process exited",
            Self::Unsupported => "not supported",
            Self::NeedsElevation => "needs administrator rights",
            Self::Cancelled => "cancelled",
            Self::InvalidData => "invalid data",
            Self::LastAccessNotSuppressed => "last-access time not protected",
            Self::Other => "failed",
        } // End of match self.
    } // End of fn as_str.
} // End of impl OsErrorKind.

impl fmt::Display for OsErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    } // End of fn fmt.
} // End of impl fmt::Display for OsErrorKind.

/// A failed OS operation, with its context.
#[derive(Debug, thiserror::Error)]
#[error("{operation} failed for {target}: {kind}{}", code_suffix(*.code))]
pub struct OsError {
    operation: OsOperation,
    target: OsTarget,
    kind: OsErrorKind,
    code: Option<i32>,
    #[source]
    source: Option<std::io::Error>,
} // End of struct OsError.

/// Formats the optional raw OS code for the error message.
fn code_suffix(code: Option<i32>) -> String {
    match code {
        Some(value) => format!(" (os code {value})"),
        None => String::new(),
    } // End of match code.
} // End of fn code_suffix.

impl OsError {
    /// Creates an error with no raw OS code and no source.
    #[must_use]
    pub fn new(operation: OsOperation, target: OsTarget, kind: OsErrorKind) -> Self {
        Self {
            operation,
            target,
            kind,
            code: None,
            source: None,
        }
    } // End of fn new.

    /// Creates the error a cancelled operation returns.
    #[must_use]
    pub fn cancelled(operation: OsOperation, target: OsTarget) -> Self {
        Self::new(operation, target, OsErrorKind::Cancelled)
    } // End of fn cancelled.

    /// Adds the raw OS code (a Win32 error or HRESULT, an errno elsewhere).
    #[must_use]
    pub fn with_code(mut self, code: i32) -> Self {
        self.code = Some(code);
        self
    } // End of fn with_code.

    /// Adds the underlying I/O error as the source; its raw OS code is kept when present.
    #[must_use]
    pub fn with_source(mut self, source: std::io::Error) -> Self {
        let raw_code: Option<i32> = source.raw_os_error();

        self.code = self.code.or(raw_code);
        self.source = Some(source);
        self
    } // End of fn with_source.

    /// The operation that failed.
    #[must_use]
    pub fn operation(&self) -> OsOperation {
        self.operation
    } // End of fn operation.

    /// What the operation was acting on.
    #[must_use]
    pub fn target(&self) -> &OsTarget {
        &self.target
    } // End of fn target.

    /// The portable failure class.
    #[must_use]
    pub fn kind(&self) -> OsErrorKind {
        self.kind
    } // End of fn kind.

    /// The raw OS code, when the OS gave one.
    #[must_use]
    pub fn code(&self) -> Option<i32> {
        self.code
    } // End of fn code.

    /// True when the caller cancelled the operation.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.kind == OsErrorKind::Cancelled
    } // End of fn is_cancelled.
} // End of impl OsError.

impl ToMessage for OsError {
    /// Renders as `error-os` with the arguments `operation` and `kind` (kebab-case selectors),
    /// `target_kind` (`system`, `path`, `file`, `process` or `volume`), `target` and, when the OS
    /// gave one, `code`.
    fn to_message(&self) -> Message {
        let operation: String = kebab(self.operation.as_str());
        let kind: String = kebab(self.kind.as_str());
        let (target_kind, target): (&'static str, String) = target_parts(&self.target);
        let message: Message = Message::new("error-os")
            .with_arg("operation", operation)
            .with_arg("kind", kind)
            .with_arg("target_kind", target_kind.to_owned())
            .with_arg("target", target);

        match self.code {
            Some(code) => message.with_arg("code", i64::from(code)),
            None => message,
        } // End of match code.
    } // End of fn to_message.
} // End of impl ToMessage for OsError.

/// Turns a short description into a Fluent selector key ("query i/o counters" becomes
/// "query-i-o-counters").
fn kebab(text: &str) -> String {
    text.replace([' ', '/'], "-")
} // End of fn kebab.

/// Splits a target into its kind selector and its display text.
fn target_parts(target: &OsTarget) -> (&'static str, String) {
    match target {
        OsTarget::System => ("system", String::new()),
        OsTarget::Path(path) => ("path", path.display().to_string()),
        OsTarget::File(key) => ("file", key.to_string()),
        OsTarget::Process(pid) => ("process", pid.to_string()),
        OsTarget::Volume(volume) => ("volume", volume.clone()),
        OsTarget::Registry(key) => ("registry", key.clone()),
        OsTarget::Service(name) => ("service", name.clone()),
        OsTarget::Task(path) => ("task", path.clone()),
        OsTarget::Drive(number) => ("drive", number.to_string()),
    } // End of match target.
} // End of fn target_parts.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_names_operation_target_kind_and_code() {
        let error = OsError::new(
            OsOperation::ReadDirectory,
            OsTarget::Path(PathBuf::from("D:/data")),
            OsErrorKind::AccessDenied,
        )
        .with_code(5);

        let text: String = error.to_string();

        assert_eq!(
            text,
            "read directory failed for D:/data: access denied (os code 5)"
        );
    } // End of fn message_names_operation_target_kind_and_code.

    #[test]
    fn source_code_fills_missing_code() {
        let source = std::io::Error::from_raw_os_error(32);
        let error = OsError::new(
            OsOperation::OpenContent,
            OsTarget::System,
            OsErrorKind::Other,
        )
        .with_source(source);

        assert_eq!(error.code(), Some(32));
        assert!(std::error::Error::source(&error).is_some());
    } // End of fn source_code_fills_missing_code.

    #[test]
    fn os_error_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}

        assert_send_sync::<OsError>();
    } // End of fn os_error_is_send_and_sync.

    #[test]
    fn to_message_uses_kebab_selectors_and_the_code() {
        let error = OsError::new(
            OsOperation::QueryIoCounters,
            OsTarget::Process(7),
            OsErrorKind::AccessDenied,
        )
        .with_code(5);
        let message: Message = error.to_message();

        assert_eq!(message.id(), "error-os");
        assert_eq!(
            message.args().get("operation"),
            Some(&crate::MessageArg::Text("query-i-o-counters".to_owned()))
        );
        assert_eq!(
            message.args().get("kind"),
            Some(&crate::MessageArg::Text("access-denied".to_owned()))
        );
        assert_eq!(
            message.args().get("code"),
            Some(&crate::MessageArg::Integer(5))
        );
    } // End of fn to_message_uses_kebab_selectors_and_the_code.
} // End of mod tests.
