//! OS capabilities of file recovery (part H.2): read-only block sources over images and raw
//! volumes, the volume identity used to refuse a destination on the source volume or disk,
//! the user's own Recycle Bin folders, shadow copies, the writer of recovered files and the
//! streaming sessions with the elevated helper.
//!
//! Undo (part H.1) never uses this module, and recovery never reads the quarantine.

use std::path::{Path, PathBuf};

pub use candor_fs_parsers::block::{
    BlockError, BlockSource, MAX_BLOCK_READ_BYTES, MemorySource, read_unaligned, read_vec,
};
pub use candor_fs_parsers::extent::ByteExtent;

use crate::cancel::CancelToken;
use crate::error::OsError;
use crate::storage::FileTime;
use crate::wide_text::WideText;

/// The largest `$I` file the Recycle Bin reader returns (bigger ones are reported, not read).
pub const MAX_RECYCLE_INFO_FILE_BYTES: usize = candor_fs_parsers::recycle::MAX_RECYCLE_INFO_BYTES;

/// Opens read-only block sources. Contract: nothing here can open a device or a file for
/// writing (`GENERIC_READ` only; a CI check enforces it on the Windows module).
pub trait RawVolumeReader: Send + Sync {
    /// Opens a raw `.img` or `.dd` image file read-only (no admin needed).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadDiskImage`.
    fn open_image(&self, path: &Path) -> Result<Box<dyn BlockSource>, OsError>;

    /// Opens a live volume (`\\?\Volume{...}` or `\\.\X:`) read-only with sector-aligned reads.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadRawVolume`; kind `NeedsElevation` for a standard user
    /// (the caller then asks the elevated helper to serve block reads over its pipe).
    fn open_volume(&self, volume: &WideText) -> Result<Box<dyn BlockSource>, OsError>;
} // End of trait RawVolumeReader.

/// Which volume and which disks a path lives on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VolumeIdentity {
    /// The volume GUID path (`\\?\Volume{...}\`), from `GetVolumeNameForVolumeMountPointW`.
    pub volume_guid_path: WideText,
    /// The physical disk numbers of the volume's extents
    /// (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`); empty when the OS does not say.
    pub disk_numbers: Vec<u32>,
} // End of struct VolumeIdentity.

/// How a destination relates to a recovery source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VolumeRelation {
    /// The same volume: refused.
    SameVolume,
    /// Another partition of a disk the source uses: refused.
    SameDisk,
    /// Another volume on other disks: allowed.
    Different,
} // End of enum VolumeRelation.

impl VolumeIdentity {
    /// How `destination` relates to this source volume. Volume GUID paths compare without
    /// regard to case; an identity with no disk numbers never counts as a different disk from
    /// itself.
    #[must_use]
    pub fn relation_to(&self, destination: &Self) -> VolumeRelation {
        let is_same_volume = self
            .volume_guid_path
            .eq_ignore_case(&destination.volume_guid_path);
        let shares_a_disk = self
            .disk_numbers
            .iter()
            .any(|disk| destination.disk_numbers.contains(disk));

        if is_same_volume {
            VolumeRelation::SameVolume
        } else if shares_a_disk {
            VolumeRelation::SameDisk
        } else {
            VolumeRelation::Different
        } // End of if is_same_volume.
    } // End of fn relation_to.
} // End of impl VolumeIdentity.

/// Resolves the volume and disks of a path or a volume (no admin needed).
pub trait VolumeIdentityProbe: Send + Sync {
    /// The identity of the volume holding `path` (`GetVolumePathNameW` first; the path need
    /// not exist yet, its nearest existing parent is used).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryVolumeIdentity`.
    fn identify_path(&self, path: &Path) -> Result<VolumeIdentity, OsError>;

    /// The identity of `volume` (`\\?\Volume{...}\`, `\\.\X:` or `X:\`).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryVolumeIdentity`.
    fn identify_volume(&self, volume: &WideText) -> Result<VolumeIdentity, OsError>;
} // End of trait VolumeIdentityProbe.

/// Whether a `$Recycle.Bin\<SID>` folder can be read without admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecycleFolderAccess {
    /// Readable (the user's own folder).
    Readable,
    /// Protected (another user's folder): reported as "needs admin", never skipped silently.
    NeedsElevation,
} // End of enum RecycleFolderAccess.

/// One `$Recycle.Bin\<SID>` folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinFolder {
    /// The drive root (`X:\`).
    pub drive_root: PathBuf,
    /// The SID folder name.
    pub sid: WideText,
    /// True for the current user's SID.
    pub is_current_user: bool,
    /// Whether it could be read.
    pub access: RecycleFolderAccess,
} // End of struct RecycleBinFolder.

/// What a `$R` item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecycleDataKind {
    /// A file.
    File,
    /// A folder (its contents are the deleted folder's contents).
    Directory,
} // End of enum RecycleDataKind.

/// One `$I` record and its `$R` partner, read from a readable folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinEntry {
    /// The drive root (`X:\`).
    pub drive_root: PathBuf,
    /// The SID folder name.
    pub sid: WideText,
    /// The `$I` file's path.
    pub info_path: PathBuf,
    /// The `$I` file's bytes (at most [`MAX_RECYCLE_INFO_FILE_BYTES`]).
    pub info_bytes: Vec<u8>,
    /// The `$R` partner, `None` for an orphan `$I`.
    pub data_path: Option<PathBuf>,
    /// The `$R` partner's kind, when it exists.
    pub data_kind: Option<RecycleDataKind>,
} // End of struct RecycleBinEntry.

/// The Recycle Bin as the current user can see it.
#[derive(Debug, Default)]
pub struct RecycleBinListing {
    /// Every SID folder found, readable or not.
    pub folders: Vec<RecycleBinFolder>,
    /// The entries of the readable folders.
    pub entries: Vec<RecycleBinEntry>,
    /// Per-folder or per-file failures (reported, never dropped).
    pub issues: Vec<OsError>,
} // End of struct RecycleBinListing.

/// Reads the Recycle Bin's own folders and restores through the shell (no admin).
pub trait RecycleBinReader: Send + Sync {
    /// Lists every fixed drive's `$Recycle.Bin` SID folders and the readable entries.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListRecycleBin` when no drive could be listed at all.
    fn list(&self, cancel: &CancelToken) -> Result<RecycleBinListing, OsError>;

    /// Restores `entry` to its original location through the shell's `undelete` verb,
    /// matched by original path and deletion time. The shell may still show a conflict dialog.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RestoreFromRecycleBin`; kind `NotFound` when no bin item
    /// matches.
    fn undelete(
        &self,
        entry: &RecycleBinEntry,
        original_path: &Path,
        deleted_at: FileTime,
    ) -> Result<(), OsError>;
} // End of trait RecycleBinReader.

/// One Volume Shadow Copy snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowCopy {
    /// The snapshot id (GUID text).
    pub id: WideText,
    /// The snapshot device object (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`).
    pub device: WideText,
    /// The original volume's name.
    pub original_volume: WideText,
    /// When the snapshot was taken.
    pub created_at: FileTime,
} // End of struct ShadowCopy.

/// Lists shadow copies and copies files out of them (admin: the elevated helper only).
/// Candor never creates, deletes or resizes shadow copies.
pub trait ShadowCopySource: Send + Sync {
    /// Lists the snapshots (`IVssBackupComponents::Query`).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListShadowCopies`; kind `NeedsElevation` for a standard user.
    fn list(&self, cancel: &CancelToken) -> Result<Vec<ShadowCopy>, OsError>;

    /// Copies `relative_path` (volume-relative) out of `shadow` to the new file
    /// `destination` on another volume; returns the bytes copied. Never overwrites.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `CopyFromShadowCopy`.
    fn copy_out(
        &self,
        shadow: &ShadowCopy,
        relative_path: &WideText,
        destination: &Path,
        cancel: &CancelToken,
    ) -> Result<u64, OsError>;
} // End of trait ShadowCopySource.

/// A recovered file being written.
pub trait RecoveredFileSink: Send {
    /// Appends `bytes`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `WriteRecoveredFile`.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), OsError>;

    /// Flushes and syncs the file; the file stays (and is reported) when this fails.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `WriteRecoveredFile`.
    fn finish(self: Box<Self>) -> Result<(), OsError>;
} // End of trait RecoveredFileSink.

/// Creates recovered files at the confirmed destination. Contract: never replaces an existing
/// file (`CREATE_NEW`); a collision fails with kind `AlreadyExists`-like `Other` and the core
/// picks a suffixed name.
pub trait RecoveredFileWriter: Send + Sync {
    /// Creates the folder `path` and its parents when missing.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `CreateDirectory`.
    fn ensure_directory(&self, path: &Path) -> Result<(), OsError>;

    /// True when something already exists at `path`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ProbePath`.
    fn exists(&self, path: &Path) -> Result<bool, OsError>;

    /// Creates the new file `path` and returns its sink.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `WriteRecoveredFile`.
    fn create_new(&self, path: &Path) -> Result<Box<dyn RecoveredFileSink>, OsError>;
} // End of trait RecoveredFileWriter.

/// One open conversation with the elevated helper after its first request (block reads,
/// MFT metadata).
pub trait ElevatedLink: Send {
    /// Sends one frame.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `PipeIo`.
    fn send(&mut self, frame: &[u8]) -> Result<(), OsError>;

    /// Receives one frame of at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `PipeIo`.
    fn receive(&mut self, limit: usize) -> Result<Vec<u8>, OsError>;
} // End of trait ElevatedLink.

/// Starts the elevated helper for a streaming operation. Callers show the operation and its
/// reason first (rule 8); the helper's first frame is its JSON response.
pub trait ElevatedSessions: Send + Sync {
    /// Starts the helper (one UAC prompt), sends `request` and returns the open link.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `Elevate` or `PipeIo`.
    fn open_session(
        &self,
        request: &[u8],
        cancel: &CancelToken,
    ) -> Result<Box<dyn ElevatedLink>, OsError>;
} // End of trait ElevatedSessions.

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(guid: &str, disks: &[u32]) -> VolumeIdentity {
        VolumeIdentity {
            volume_guid_path: WideText::from_str_units(guid),
            disk_numbers: disks.to_vec(),
        }
    }

    #[test]
    fn same_volume_ignores_case() {
        let source = identity(r"\\?\Volume{ABC}\", &[0]);
        let destination = identity(r"\\?\volume{abc}\", &[0]);

        assert_eq!(source.relation_to(&destination), VolumeRelation::SameVolume);
    }

    #[test]
    fn another_partition_of_the_same_disk_is_same_disk() {
        let source = identity(r"\\?\Volume{A}\", &[1]);
        let destination = identity(r"\\?\Volume{B}\", &[2, 1]);

        assert_eq!(source.relation_to(&destination), VolumeRelation::SameDisk);
    }

    #[test]
    fn other_volume_on_other_disk_is_different() {
        let source = identity(r"\\?\Volume{A}\", &[1]);
        let destination = identity(r"\\?\Volume{B}\", &[2]);

        assert_eq!(source.relation_to(&destination), VolumeRelation::Different);
    }
}
