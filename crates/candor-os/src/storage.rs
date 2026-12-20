//! Storage traits and the OS-neutral metadata they return.
//!
//! - [`VolumeSource`] lists volumes and enumerates one directory at a time without following
//!   reparse points and without opening file content.
//! - [`ContentReader`] reads byte ranges of files whose content is on this PC; it refuses
//!   cloud placeholders instead of downloading them.
//! - [`PathProbe`] answers whether a path exists by reading attributes only.
//!
//! Paths passed to these traits are plain absolute paths; implementations add any OS-specific
//! long-path syntax themselves.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::OsError;

/// A volume serial number (the 64-bit `VolumeSerialNumber` of `FILE_ID_INFO` on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VolumeSerial(pub u64);

/// A 128-bit file id, unique within one volume (`FILE_ID_128` on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileId(pub u128);

/// Volume serial plus file id: identifies one file on one computer, whatever its names.
///
/// Hard links share a key, so each key is charged once in size accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileKey {
    /// The volume the file lives on.
    pub volume: VolumeSerial,
    /// The file's id within that volume.
    pub file: FileId,
} // End of struct FileKey.

impl fmt::Display for FileKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:016x}:{:032x}", self.volume.0, self.file.0)
    } // End of fn fmt.
} // End of impl fmt::Display for FileKey.

/// A point in time as 100-nanosecond intervals since 1601-01-01 UTC (Windows `FILETIME`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileTime(pub u64);

/// 100-ns intervals between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// 100-ns intervals per second.
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

impl FileTime {
    /// Converts to a [`SystemTime`]; times before 1970 are supported where the platform allows.
    #[must_use]
    pub fn to_system_time(self) -> Option<SystemTime> {
        let is_after_unix_epoch = self.0 >= FILETIME_UNIX_EPOCH;

        if is_after_unix_epoch {
            let since_epoch: Duration = ticks_to_duration(self.0 - FILETIME_UNIX_EPOCH);

            UNIX_EPOCH.checked_add(since_epoch)
        } else {
            let before_epoch: Duration = ticks_to_duration(FILETIME_UNIX_EPOCH - self.0);

            UNIX_EPOCH.checked_sub(before_epoch)
        } // End of if is_after_unix_epoch.
    } // End of fn to_system_time.

    /// Converts from a [`SystemTime`]; `None` when it is outside the `FILETIME` range.
    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Option<Self> {
        let ticks: Option<u64> = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => {
                duration_to_ticks(after).and_then(|value| FILETIME_UNIX_EPOCH.checked_add(value))
            }
            Err(before) => duration_to_ticks(before.duration())
                .and_then(|value| FILETIME_UNIX_EPOCH.checked_sub(value)),
        }; // End of match duration_since.

        ticks.map(Self)
    } // End of fn from_system_time.
} // End of impl FileTime.

/// Converts 100-ns ticks to a duration.
fn ticks_to_duration(ticks: u64) -> Duration {
    let seconds: u64 = ticks / FILETIME_TICKS_PER_SECOND;
    let remainder_ticks: u64 = ticks % FILETIME_TICKS_PER_SECOND;
    // remainder_ticks < 10^7, so the product is < 10^9 and fits in u32.
    let nanos: u32 = u32::try_from(remainder_ticks * 100).unwrap_or(0);

    Duration::new(seconds, nanos)
} // End of fn ticks_to_duration.

/// Converts a duration to 100-ns ticks; `None` on overflow.
fn duration_to_ticks(duration: Duration) -> Option<u64> {
    let ticks: u128 = duration.as_nanos() / 100;

    u64::try_from(ticks).ok()
} // End of fn duration_to_ticks.

/// File attribute bits. The values mirror the Win32 `FILE_ATTRIBUTE_*` constants so the
/// Windows implementation passes raw values; other platforms map their flags onto them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FileAttributes(pub u32);

impl FileAttributes {
    /// Read-only.
    pub const READONLY: u32 = 0x0000_0001;
    /// Hidden.
    pub const HIDDEN: u32 = 0x0000_0002;
    /// Used by the operating system.
    pub const SYSTEM: u32 = 0x0000_0004;
    /// A directory.
    pub const DIRECTORY: u32 = 0x0000_0010;
    /// Marked for backup or removal.
    pub const ARCHIVE: u32 = 0x0000_0020;
    /// Temporary storage.
    pub const TEMPORARY: u32 = 0x0000_0100;
    /// A sparse file.
    pub const SPARSE_FILE: u32 = 0x0000_0200;
    /// Has a reparse point (symlink, junction, cloud placeholder, WOF and others).
    pub const REPARSE_POINT: u32 = 0x0000_0400;
    /// Compressed by the file system.
    pub const COMPRESSED: u32 = 0x0000_0800;
    /// Content is not immediately available (moved to offline storage).
    pub const OFFLINE: u32 = 0x0000_1000;
    /// Encrypted by the file system.
    pub const ENCRYPTED: u32 = 0x0000_4000;
    /// Pinned: the user asked to keep the content on this PC.
    pub const PINNED: u32 = 0x0008_0000;
    /// Unpinned: the content may be freed from this PC.
    pub const UNPINNED: u32 = 0x0010_0000;
    /// Opening the entry would fetch it from a remote store.
    pub const RECALL_ON_OPEN: u32 = 0x0004_0000;
    /// Reading the content would fetch it from a remote store (a cloud-only file).
    pub const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    /// True when every bit of `flag` is set.
    #[must_use]
    pub fn contains(self, flag: u32) -> bool {
        self.0 & flag == flag
    } // End of fn contains.

    /// True for a directory.
    #[must_use]
    pub fn is_directory(self) -> bool {
        self.contains(Self::DIRECTORY)
    } // End of fn is_directory.

    /// True when the entry has a reparse point.
    #[must_use]
    pub fn is_reparse_point(self) -> bool {
        self.contains(Self::REPARSE_POINT)
    } // End of fn is_reparse_point.

    /// True when touching the content could download it: offline, recall-on-open or
    /// recall-on-data-access. Such content must never be read during analysis.
    #[must_use]
    pub fn is_cloud_only(self) -> bool {
        let cloud_bits: u32 = Self::OFFLINE | Self::RECALL_ON_OPEN | Self::RECALL_ON_DATA_ACCESS;

        self.0 & cloud_bits != 0
    } // End of fn is_cloud_only.
} // End of impl FileAttributes.

/// A reparse tag (`IO_REPARSE_TAG_*` values on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReparseTag(pub u32);

impl ReparseTag {
    /// A junction or volume mount point.
    pub const MOUNT_POINT: u32 = 0xA000_0003;
    /// A symbolic link.
    pub const SYMLINK: u32 = 0xA000_000C;
    /// A Windows Overlay Filter (`compact /exe`) file.
    pub const WOF: u32 = 0x8000_0017;
    /// A deduplicated file.
    pub const DEDUP: u32 = 0x8000_0013;
    /// An app execution alias.
    pub const APP_EXEC_LINK: u32 = 0x8000_001B;
    /// The base cloud-files tag; variants differ only in bits 12 to 15.
    pub const CLOUD: u32 = 0x9000_001A;
    /// The bits that vary among cloud-files tags.
    pub const CLOUD_MASK: u32 = 0x0000_F000;
    /// Set on tags whose entry stands for another named entity (links, junctions).
    pub const NAME_SURROGATE_BIT: u32 = 0x2000_0000;

    /// True for a cloud-files placeholder tag (any of its variants).
    #[must_use]
    pub fn is_cloud(self) -> bool {
        self.0 & !Self::CLOUD_MASK == Self::CLOUD
    } // End of fn is_cloud.

    /// True when the entry stands for another named entity (links and junctions).
    #[must_use]
    pub fn is_name_surrogate(self) -> bool {
        self.0 & Self::NAME_SURROGATE_BIT != 0
    } // End of fn is_name_surrogate.
} // End of impl ReparseTag.

/// What kind of entry a directory listing returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A regular file (including WOF-compressed and deduplicated files).
    File,
    /// A directory.
    Directory,
    /// A symbolic link; never followed.
    Symlink,
    /// A junction or mount point; never followed, its target is recorded.
    Junction,
    /// Any other reparse point that stands for another entity; never followed.
    OtherReparse,
    /// A cloud placeholder: its content may not be on this PC and is never read.
    CloudPlaceholder,
} // End of enum EntryKind.

/// Created, last-write and last-access times; `None` when the file system does not keep one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Timestamps {
    /// Creation time.
    pub created: Option<FileTime>,
    /// Last-write time ("old" files are judged by this one).
    pub last_write: Option<FileTime>,
    /// Last-access time (often not maintained by the file system).
    pub last_access: Option<FileTime>,
} // End of struct Timestamps.

/// Metadata of one directory entry, read without opening its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMetadata {
    /// The entry's own name (one path segment).
    pub name: OsString,
    /// The file key, when the enumeration provides it without opening the file.
    pub file_key: Option<FileKey>,
    /// Logical size in bytes (end of file); 0 for directories.
    pub logical_size: u64,
    /// Bytes allocated on disk (compression, sparseness and WOF make it differ), when known.
    pub allocated_size: Option<u64>,
    /// Attribute bits, including the cloud-placeholder bits.
    pub attributes: FileAttributes,
    /// The reparse tag when [`FileAttributes::REPARSE_POINT`] is set.
    pub reparse_tag: Option<ReparseTag>,
    /// Created, last-write and last-access times.
    pub times: Timestamps,
    /// Number of hard links, when the source provides it; `None` means unknown.
    pub link_count: Option<u32>,
} // End of struct EntryMetadata.

impl EntryMetadata {
    /// Classifies the entry from its attributes and reparse tag.
    ///
    /// Cloud attributes win over everything, so a placeholder is never treated as readable;
    /// WOF and dedup tags are plain files; other name surrogates are links.
    #[must_use]
    pub fn kind(&self) -> EntryKind {
        let is_cloud_tag = self.reparse_tag.is_some_and(ReparseTag::is_cloud);
        let is_cloud = self.attributes.is_cloud_only() || is_cloud_tag;
        let is_directory = self.attributes.is_directory();

        if is_cloud {
            return EntryKind::CloudPlaceholder;
        } // End of if is_cloud.

        let Some(tag) = self.reparse_tag else {
            return plain_kind(is_directory);
        }; // End of let-else tag.

        match tag.0 {
            ReparseTag::SYMLINK => EntryKind::Symlink,
            ReparseTag::MOUNT_POINT => EntryKind::Junction,
            _ if tag.is_name_surrogate() => EntryKind::OtherReparse,
            _ => plain_kind(is_directory),
        } // End of match tag.
    } // End of fn kind.
} // End of impl EntryMetadata.

/// The kind of an entry with no reparse point that matters.
fn plain_kind(is_directory: bool) -> EntryKind {
    if is_directory {
        EntryKind::Directory
    } else {
        EntryKind::File
    } // End of if is_directory.
} // End of fn plain_kind.

/// One entry inside a directory whose metadata could not be read.
#[derive(Debug)]
pub struct EntryIssue {
    /// The entry's name, when the enumeration returned it.
    pub name: Option<OsString>,
    /// Why its metadata is missing.
    pub error: OsError,
} // End of struct EntryIssue.

/// The result of enumerating one directory.
#[derive(Debug, Default)]
pub struct DirListing {
    /// Entries read successfully, without `.` and `..`.
    pub entries: Vec<EntryMetadata>,
    /// Entries whose metadata could not be read; reported, never skipped silently.
    pub issues: Vec<EntryIssue>,
} // End of struct DirListing.

/// The kind of media a volume lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MediaKind {
    /// A fixed local disk.
    Fixed,
    /// A removable drive.
    Removable,
    /// A network share.
    Network,
    /// An optical drive.
    Optical,
    /// A RAM disk.
    RamDisk,
    /// The OS did not say.
    Unknown,
} // End of enum MediaKind.

/// One mounted volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeInfo {
    /// A stable id (the volume GUID path on Windows).
    pub id: String,
    /// Where the volume is mounted (drive letters and folders).
    pub mount_points: Vec<PathBuf>,
    /// The volume label, when set.
    pub label: Option<String>,
    /// The file-system name, such as `NTFS`.
    pub file_system: String,
    /// The volume serial, when known.
    pub serial: Option<VolumeSerial>,
    /// Total size in bytes.
    pub total_bytes: u64,
    /// Free bytes on the volume.
    pub free_bytes: u64,
    /// Free bytes available to the current user (quotas can make it smaller).
    pub available_bytes: u64,
    /// Cluster (allocation unit) size in bytes, when known.
    pub cluster_size: Option<u64>,
    /// The media kind.
    pub media: MediaKind,
    /// True for the volume the OS runs from.
    pub is_system: bool,
} // End of struct VolumeInfo.

/// Lists volumes and enumerates directories, read-only.
///
/// Contract for implementations: never open file content, never follow a reparse point,
/// never hydrate a cloud placeholder, never change any time stamp, and turn every failure into
/// an [`OsError`] or an [`EntryIssue`] instead of skipping silently.
pub trait VolumeSource: Send + Sync {
    /// Lists the mounted volumes.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListVolumes` when the OS refuses the listing.
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError>;

    /// Reads the metadata of one path (a scan root) without following a reparse point.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadMetadata`, for example `NotFound` or `AccessDenied`.
    fn metadata(&self, path: &Path) -> Result<EntryMetadata, OsError>;

    /// Enumerates the direct children of one directory.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadDirectory` when the directory cannot be listed at all,
    /// or kind `Cancelled` when `cancel` fired during the listing.
    fn read_dir(&self, directory: &Path, cancel: &CancelToken) -> Result<DirListing, OsError>;
} // End of trait VolumeSource.

/// An open file whose content can be read by ranges.
pub trait ContentHandle: Send {
    /// The file's logical size in bytes when it was opened.
    fn size(&self) -> u64;

    /// Reads up to `buffer.len()` bytes at `offset`; returns how many were read (0 at the end).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadContent`.
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, OsError>;
} // End of trait ContentHandle.

/// Opens files whose content is on this PC, for hashing.
///
/// Contract for implementations: check the cloud attributes before opening and refuse
/// placeholders with kind `CloudNotExpanded`; open with no-recall semantics, read-only, with no
/// write access of any kind; report `LastAccessNotSuppressed` conditions as errors rather than
/// changing times silently.
pub trait ContentReader: Send + Sync {
    /// Opens `path` for range reads.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `OpenContent`; kind `CloudNotExpanded` for placeholders.
    fn open(&self, path: &Path) -> Result<Box<dyn ContentHandle>, OsError>;
} // End of trait ContentReader.

/// The state of a path as seen by [`PathProbe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathState {
    /// The path exists; its attributes were read without opening content.
    Present(FileAttributes),
    /// The path's volume is mounted, fixed and local, and the path does not exist.
    Missing,
    /// The path's volume is not mounted, so nothing can be said.
    VolumeNotMounted,
    /// The path is on media that is not fixed and local, so a miss is not conclusive.
    NotFixedLocal(MediaKind),
} // End of enum PathState.

/// Checks whether paths exist by reading attributes only (for shortcut targets).
pub trait PathProbe: Send + Sync {
    /// Returns the state of `path` without opening its content or resolving shortcuts.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ProbePath` when the state cannot be decided (for example
    /// access denied on a parent folder).
    fn path_state(&self, path: &Path) -> Result<PathState, OsError>;
} // End of trait PathProbe.

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(attributes: u32, tag: Option<u32>) -> EntryMetadata {
        EntryMetadata {
            name: OsString::from("x"),
            file_key: None,
            logical_size: 0,
            allocated_size: None,
            attributes: FileAttributes(attributes),
            reparse_tag: tag.map(ReparseTag),
            times: Timestamps::default(),
            link_count: None,
        }
    } // End of fn entry.

    #[test]
    fn cloud_attributes_win_over_directory_and_tags() {
        let recall = entry(FileAttributes::RECALL_ON_DATA_ACCESS, None);
        let cloud_dir = entry(
            FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT,
            Some(0x9000_101A),
        );

        assert_eq!(recall.kind(), EntryKind::CloudPlaceholder);
        assert_eq!(cloud_dir.kind(), EntryKind::CloudPlaceholder);
    } // End of fn cloud_attributes_win_over_directory_and_tags.

    #[test]
    fn links_are_classified_and_wof_stays_a_file() {
        let link = entry(FileAttributes::REPARSE_POINT, Some(ReparseTag::SYMLINK));
        let junction = entry(
            FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT,
            Some(ReparseTag::MOUNT_POINT),
        );
        let wof = entry(FileAttributes::REPARSE_POINT, Some(ReparseTag::WOF));
        let surrogate = entry(FileAttributes::REPARSE_POINT, Some(0xA000_0099));

        assert_eq!(link.kind(), EntryKind::Symlink);
        assert_eq!(junction.kind(), EntryKind::Junction);
        assert_eq!(wof.kind(), EntryKind::File);
        assert_eq!(surrogate.kind(), EntryKind::OtherReparse);
        assert_eq!(
            entry(FileAttributes::DIRECTORY, None).kind(),
            EntryKind::Directory
        );
    } // End of fn links_are_classified_and_wof_stays_a_file.

    #[test]
    fn file_time_round_trips_through_system_time() {
        let original = FileTime(FILETIME_UNIX_EPOCH + 12_345_678_901);
        let system: SystemTime = original.to_system_time().unwrap();
        let back: FileTime = FileTime::from_system_time(system).unwrap();

        assert_eq!(back, original);
    } // End of fn file_time_round_trips_through_system_time.

    #[test]
    fn file_time_before_unix_epoch_converts() {
        let early = FileTime(FILETIME_UNIX_EPOCH - FILETIME_TICKS_PER_SECOND);
        let system: SystemTime = early.to_system_time().unwrap();
        let expected: SystemTime = UNIX_EPOCH.checked_sub(Duration::from_secs(1)).unwrap();

        assert_eq!(system, expected);
    } // End of fn file_time_before_unix_epoch_converts.
} // End of mod tests.
