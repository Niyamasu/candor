//! OS-neutral traits and types for the operating-system capabilities Candor reads.
//!
//! `candor-core` holds all logic and talks to the operating system only through the traits
//! defined here. `candor-os-windows` implements them for Windows and `candor-testkit`
//! implements them in memory, so core logic is tested on any OS.
//!
//! - [`storage`]: [`VolumeSource`] (volumes and one-directory enumeration), [`ContentReader`]
//!   (range reads of non-cloud files) and [`PathProbe`] (attribute-only existence checks).
//! - [`resources`]: [`ResourceProbe`] (processes, memory, CPU, I/O, connections, GPU samples
//!   and system totals).
//! - [`capability`]: [`CapabilityQuery`], which answers "can this machine do X?" with a
//!   [`Limitation`] when it cannot.
//! - [`cleaning`]: the traits cleaning, quarantine, undo and elevation use ([`KnownFolders`],
//!   [`FileIdentity`], [`InUseProbe`], [`SyncRootProbe`], [`FreeSpaceProbe`],
//!   [`FileOperations`], [`RecycleBin`], [`OsCommandRunner`], [`Elevation`]).
//! - [`startup`]: [`StartupStore`], [`ServiceStore`], [`TaskStore`] and
//!   [`SignatureVerifier`] (part D).
//! - [`software`]: [`InstalledSoftware`] (part E).
//! - [`drives`]: [`DriveHealthSource`] and [`PowerSource`] (part F).
//! - [`wide_text`]: [`WideText`], an OS string kept as its exact UTF-16 units.
//! - [`cancel`] and [`progress`]: the cancellation token and the progress sink shared by every
//!   long operation.
//! - [`error`] and [`message`]: the typed [`OsError`] and the Fluent-backed [`Message`] and
//!   [`Limitation`] values.
//!
//! Every implementation must keep the safety rules: reads never change what they read, cloud
//! placeholders are never hydrated, and nothing needs administrator rights unless a
//! [`Limitation`] says so.

#![forbid(unsafe_code)]

pub mod cancel;
pub mod capability;
pub mod cleaning;
pub mod drives;
pub mod error;
pub mod message;
pub mod privacy;
pub mod progress;
pub mod recovery;
pub mod resources;
pub mod software;
pub mod startup;
pub mod storage;
pub mod wide_text;

pub use cancel::{CancelToken, Cancelled};
pub use capability::{Capability, CapabilityQuery, CapabilityStatus};
pub use cleaning::{
    CapturedMetadata, CommandOutput, Elevation, FileIdentity, FileIdentityInfo, FileOperations,
    FreeSpace, FreeSpaceProbe, InUseProbe, KnownFolder, KnownFolders, MetadataApplied, OsCommand,
    OsCommandRunner, ProcessUse, RecycleBin, RecycleBinUsage, StreamInfo, SyncProvider,
    SyncRootProbe, SystemProgram,
};
pub use drives::{
    AcLine, AtaSmartData, BatteryReading, BusKind, DriveHealthSource, DriveMedia, DriveSummary,
    PhysicalDrive, PowerSource, PowerState, QueryAnswer, TemperatureReading,
};
pub use error::{OsError, OsErrorKind, OsOperation, OsTarget};
pub use message::{Limitation, LimitationSeverity, Message, MessageArg, ToMessage};
pub use privacy::{BrowserPageLauncher, OverwriteReport, RecentListsCleaner, SecureOverwriter};
pub use progress::{ChannelProgress, NullProgress, ProgressEvent, ProgressSink, ProgressStage};
pub use recovery::{
    BlockError, BlockSource, ByteExtent, ElevatedLink, ElevatedSessions, MAX_BLOCK_READ_BYTES,
    MemorySource, RawVolumeReader, RecoveredFileSink, RecoveredFileWriter, RecycleBinEntry,
    RecycleBinFolder, RecycleBinListing, RecycleBinReader, RecycleDataKind, RecycleFolderAccess,
    ShadowCopy, ShadowCopySource, VolumeIdentity, VolumeIdentityProbe, VolumeRelation,
    read_unaligned, read_vec,
};
pub use resources::{
    Connection, CpuTimes, GpuEngineReading, GpuMemoryReading, GpuReadings, IoCounters, IpFamily,
    MemoryCounters, ProcessAccess, ProcessInfo, ProcessKey, ProcessSample, ResourceProbe,
    ServiceInfo, SystemTotals, TcpState, TransportProtocol,
};
pub use software::{
    AppxPackage, InstalledSoftware, MsiContext, MsiProduct, RegistryHive, UninstallCommand,
    UninstallEntry, UninstallerExit, UserAssistValue,
};
pub use startup::{
    ApprovedKind, ApprovedSlot, BootEvent, Browser, BrowserFileKind, BrowserProfileFile,
    OWN_TASK_FOLDERS, OwnTaskSpec, RegistryView, RevocationCheck, ScheduledTaskInfo, ServiceEntry,
    ServiceListing, ServiceRunState, ServiceStartConfig, ServiceStartType, ServiceStore,
    SignatureInfo, SignatureStatus, SignatureVerifier, StartupEntry, StartupListing, StartupScope,
    StartupSource, StartupSourceIssue, StartupStore, TaskAction, TaskListing, TaskPath,
    TaskSchedule, TaskState, TaskStore, TaskTriggerKind, TimeOfDay, WeekdaySet,
};
pub use storage::{
    ContentHandle, ContentReader, DirListing, EntryIssue, EntryKind, EntryMetadata, FileAttributes,
    FileId, FileKey, FileTime, MediaKind, PathProbe, PathState, ReparseTag, Timestamps, VolumeInfo,
    VolumeSerial, VolumeSource,
};
pub use wide_text::WideText;
