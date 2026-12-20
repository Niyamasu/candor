//! [`SandboxFileOps`]: [`FileOperations`], [`FileIdentity`], [`ContentReader`] and
//! [`VolumeSource`] on the real disk with `std::fs`, refusing every path [`Sandbox::check`]
//! rejects (checked right before each operation, on the path as given and as resolved).
//!
//! Used by tests that need real files and real process kills (quarantine kill tests). Limits,
//! all documented and covered by the Windows implementation instead: SDDL, alternate streams
//! and hard-link counts are not read (`std` has no API for them), only times and the read-only
//! bit are written back, and the private folder is a plain folder. File keys come from a
//! pluggable source (the default hashes the path, so it is stable only while the path is).

use std::collections::hash_map::DefaultHasher;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use candor_os::{
    CancelToken, CapturedMetadata, ContentHandle, ContentReader, DirListing, EntryIssue,
    EntryMetadata, FileAttributes, FileId, FileIdentity, FileIdentityInfo, FileKey, FileOperations,
    FileTime, MetadataApplied, OsError, OsErrorKind, OsOperation, OsTarget, ReparseTag, Timestamps,
    VolumeInfo, VolumeSerial, VolumeSource,
};

use crate::sandbox::Sandbox;

/// The volume serial the default key source reports.
const DEFAULT_VOLUME_SERIAL: u64 = 0x5A4D_B0C5;

/// Gives the file key of a path.
pub type KeySource = Box<dyn Fn(&Path) -> Result<FileKey, OsError> + Send + Sync>;

/// File operations confined to one sandbox.
pub struct SandboxFileOps<'s> {
    sandbox: &'s Sandbox,
    keys: KeySource,
} // End of struct SandboxFileOps.

impl fmt::Debug for SandboxFileOps<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SandboxFileOps")
            .field("sandbox", &self.sandbox.path())
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl fmt::Debug for SandboxFileOps.

impl<'s> SandboxFileOps<'s> {
    /// Operations inside `sandbox`, with path-hash file keys.
    #[must_use]
    pub fn new(sandbox: &'s Sandbox) -> Self {
        Self {
            sandbox,
            keys: Box::new(path_key),
        }
    } // End of fn new.

    /// Replaces the key source (for example the Windows file id read by handle, which stays
    /// the same across renames).
    #[must_use]
    pub fn with_key_source(mut self, keys: KeySource) -> Self {
        self.keys = keys;
        self
    } // End of fn with_key_source.

    /// Refuses `path` unless the sandbox accepts it now.
    fn guard(&self, path: &Path, operation: OsOperation) -> Result<(), OsError> {
        match self.sandbox.check(path) {
            Ok(_resolved) => Ok(()),
            Err(_refused) => Err(os_error(operation, path, OsErrorKind::AccessDenied)),
        } // End of match check.
    } // End of fn guard.

    /// The path with its parent resolved by the OS and its last component kept as is.
    fn final_path(&self, path: &Path, operation: OsOperation) -> Result<PathBuf, OsError> {
        let refused = |_error| os_error(operation, path, OsErrorKind::AccessDenied);
        let is_sandbox_root = path == self.sandbox.path();
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return self.sandbox.check(path).map_err(refused);
        }; // End of let-else parent and name.

        // The sandbox folder's own parent is outside the sandbox, so the folder is resolved
        // as a whole (it is never a link: the sandbox created it).
        if is_sandbox_root {
            return self.sandbox.check(path).map_err(refused);
        } // End of if is_sandbox_root.
        let resolved_parent: PathBuf = self.sandbox.check(parent).map_err(refused)?;

        Ok(resolved_parent.join(name))
    } // End of fn final_path.

    /// The identity of `path` (never following a link at the last component).
    fn identity(&self, path: &Path, operation: OsOperation) -> Result<FileIdentityInfo, OsError> {
        self.guard(path, operation)?;

        let metadata: fs::Metadata =
            fs::symlink_metadata(path).map_err(|source| io_error(operation, path, source))?;
        let entry: EntryMetadata = self.entry_metadata(path, &metadata);
        let key: FileKey = (self.keys)(path)?;

        Ok(FileIdentityInfo {
            key,
            final_path: self.final_path(path, operation)?,
            link_count: 1,
            attributes: entry.attributes,
            reparse_tag: entry.reparse_tag,
            logical_size: entry.logical_size,
            allocated_size: None,
            times: entry.times,
        })
    } // End of fn identity.

    /// Maps `std` metadata to an entry.
    fn entry_metadata(&self, path: &Path, metadata: &fs::Metadata) -> EntryMetadata {
        let is_link = metadata.file_type().is_symlink();
        let logical_size: u64 = if metadata.is_file() {
            metadata.len()
        } else {
            0
        }; // End of if is_file.

        EntryMetadata {
            name: path.file_name().map(OsString::from).unwrap_or_default(),
            file_key: (self.keys)(path).ok(),
            logical_size,
            allocated_size: None,
            attributes: attributes(metadata),
            reparse_tag: is_link.then_some(ReparseTag(ReparseTag::SYMLINK)),
            times: times(metadata),
            link_count: None,
        }
    } // End of fn entry_metadata.
} // End of impl SandboxFileOps.

/// The default key: the volume serial [`DEFAULT_VOLUME_SERIAL`] and a hash of the path.
fn path_key(path: &Path) -> Result<FileKey, OsError> {
    let mut hasher = DefaultHasher::new();

    path.hash(&mut hasher);

    let id: u128 = u128::from(hasher.finish());

    Ok(FileKey {
        volume: VolumeSerial(DEFAULT_VOLUME_SERIAL),
        file: FileId(id),
    })
} // End of fn path_key.

/// Builds an [`OsError`] for `path`.
fn os_error(operation: OsOperation, path: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(operation, OsTarget::Path(path.to_path_buf()), kind)
} // End of fn os_error.

/// Maps an I/O error.
fn io_error(operation: OsOperation, path: &Path, source: io::Error) -> OsError {
    let kind: OsErrorKind = match source.kind() {
        io::ErrorKind::NotFound => OsErrorKind::NotFound,
        io::ErrorKind::PermissionDenied => OsErrorKind::AccessDenied,
        _ => OsErrorKind::Other,
    }; // End of match kind.

    os_error(operation, path, kind).with_source(source)
} // End of fn io_error.

/// The attribute bits of `metadata`.
#[cfg(windows)]
fn attributes(metadata: &fs::Metadata) -> FileAttributes {
    use std::os::windows::fs::MetadataExt;

    FileAttributes(metadata.file_attributes())
} // End of fn attributes.

/// The attribute bits of `metadata` (folder and read-only only off Windows).
#[cfg(not(windows))]
fn attributes(metadata: &fs::Metadata) -> FileAttributes {
    let folder: u32 = if metadata.is_dir() {
        FileAttributes::DIRECTORY
    } else {
        0
    }; // End of if is_dir.
    let read_only: u32 = if metadata.permissions().readonly() {
        FileAttributes::READONLY
    } else {
        0
    }; // End of if readonly.

    FileAttributes(folder | read_only)
} // End of fn attributes.

/// The times of `metadata`.
fn times(metadata: &fs::Metadata) -> Timestamps {
    let convert = |time: io::Result<SystemTime>| time.ok().and_then(FileTime::from_system_time);

    Timestamps {
        created: convert(metadata.created()),
        last_write: convert(metadata.modified()),
        last_access: convert(metadata.accessed()),
    }
} // End of fn times.

/// True when something exists at `path` (links count as themselves).
fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
} // End of fn exists.

impl FileIdentity for SandboxFileOps<'_> {
    fn identify(&self, path: &Path) -> Result<FileIdentityInfo, OsError> {
        self.identity(path, OsOperation::IdentifyFile)
    } // End of fn identify.
} // End of impl FileIdentity for SandboxFileOps.

impl FileOperations for SandboxFileOps<'_> {
    fn capture(&self, path: &Path) -> Result<CapturedMetadata, OsError> {
        let identity: FileIdentityInfo = self.identity(path, OsOperation::CaptureMetadata)?;

        Ok(CapturedMetadata {
            identity,
            sddl: None,
            sacl_captured: false,
            streams: Vec::new(),
        })
    } // End of fn capture.

    fn rename_same_volume(&self, from: &Path, to: &Path) -> Result<(), OsError> {
        let operation = OsOperation::MoveFile;
        let is_taken = exists(to);

        self.guard(from, operation)?;
        self.guard(to, operation)?;

        if is_taken {
            return Err(os_error(operation, to, OsErrorKind::Other));
        } // End of if is_taken.

        fs::rename(from, to).map_err(|source| io_error(operation, from, source))
    } // End of fn rename_same_volume.

    fn copy_new(&self, from: &Path, to: &Path) -> Result<(), OsError> {
        let operation = OsOperation::CopyFile;

        self.guard(from, operation)?;
        self.guard(to, operation)?;

        let mut source: File =
            File::open(from).map_err(|error| io_error(operation, from, error))?;
        let mut target: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)
            .map_err(|error| io_error(operation, to, error))?;

        io::copy(&mut source, &mut target).map_err(|error| io_error(operation, to, error))?;
        target
            .sync_all()
            .map_err(|error| io_error(operation, to, error))
    } // End of fn copy_new.

    fn apply_metadata(
        &self,
        path: &Path,
        metadata: &CapturedMetadata,
    ) -> Result<MetadataApplied, OsError> {
        let operation = OsOperation::ApplyMetadata;

        self.guard(path, operation)?;
        set_times(path, &metadata.identity.times)
            .map_err(|source| io_error(operation, path, source))?;
        set_read_only(path, metadata.identity.attributes)
            .map_err(|source| io_error(operation, path, source))?;
        Ok(MetadataApplied {
            times: true,
            attributes: false,
            dacl: false,
            owner: false,
        })
    } // End of fn apply_metadata.

    fn create_private_dir(&self, path: &Path) -> Result<(), OsError> {
        let operation = OsOperation::CreateDirectory;

        self.guard(path, operation)?;
        fs::create_dir_all(path).map_err(|source| io_error(operation, path, source))
    } // End of fn create_private_dir.

    fn delete_permanently(&self, path: &Path) -> Result<(), OsError> {
        let operation = OsOperation::DeleteFile;

        self.guard(path, operation)?;

        let metadata: fs::Metadata =
            fs::symlink_metadata(path).map_err(|source| io_error(operation, path, source))?;
        let removed: io::Result<()> = if metadata.is_dir() {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }; // End of if is_dir.

        removed.map_err(|source| io_error(operation, path, source))
    } // End of fn delete_permanently.
} // End of impl FileOperations for SandboxFileOps.

/// Writes created, last-write and last-access times (a handle with write-attributes access
/// only, opened without following a link).
#[cfg(windows)]
fn set_times(path: &Path, times: &Timestamps) -> io::Result<()> {
    use std::fs::FileTimes;
    use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};

    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let file: File = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut file_times = FileTimes::new();

    if let Some(created) = times.created.and_then(FileTime::to_system_time) {
        file_times = file_times.set_created(created);
    } // End of if let created.

    if let Some(written) = times.last_write.and_then(FileTime::to_system_time) {
        file_times = file_times.set_modified(written);
    } // End of if let written.

    if let Some(accessed) = times.last_access.and_then(FileTime::to_system_time) {
        file_times = file_times.set_accessed(accessed);
    } // End of if let accessed.

    file.set_times(file_times)
} // End of fn set_times.

/// Writes last-write and last-access times of a file (folders are left as they are).
#[cfg(not(windows))]
fn set_times(path: &Path, times: &Timestamps) -> io::Result<()> {
    use std::fs::FileTimes;

    let is_file = fs::symlink_metadata(path)?.is_file();

    if !is_file {
        return Ok(());
    } // End of if not is_file.

    let file: File = OpenOptions::new().write(true).open(path)?;
    let mut file_times = FileTimes::new();

    if let Some(written) = times.last_write.and_then(FileTime::to_system_time) {
        file_times = file_times.set_modified(written);
    } // End of if let written.

    if let Some(accessed) = times.last_access.and_then(FileTime::to_system_time) {
        file_times = file_times.set_accessed(accessed);
    } // End of if let accessed.

    file.set_times(file_times)
} // End of fn set_times.

/// Writes the read-only bit of `attributes` (the only attribute `std` can set).
fn set_read_only(path: &Path, attributes: FileAttributes) -> io::Result<()> {
    let metadata: fs::Metadata = fs::symlink_metadata(path)?;
    let is_link = metadata.file_type().is_symlink();
    let wants_read_only = attributes.contains(FileAttributes::READONLY);
    let mut permissions: fs::Permissions = metadata.permissions();
    let is_already = permissions.readonly() == wants_read_only;

    if is_link || is_already {
        return Ok(());
    } // End of if nothing to change.

    permissions.set_readonly(wants_read_only);
    fs::set_permissions(path, permissions)
} // End of fn set_read_only.

/// An open sandbox file.
#[derive(Debug)]
struct SandboxHandle {
    file: File,
    size: u64,
    path: PathBuf,
} // End of struct SandboxHandle.

impl ContentHandle for SandboxHandle {
    fn size(&self) -> u64 {
        self.size
    } // End of fn size.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, OsError> {
        let operation = OsOperation::ReadContent;

        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|source| io_error(operation, &self.path, source))?;
        self.file
            .read(buffer)
            .map_err(|source| io_error(operation, &self.path, source))
    } // End of fn read_at.
} // End of impl ContentHandle for SandboxHandle.

impl ContentReader for SandboxFileOps<'_> {
    fn open(&self, path: &Path) -> Result<Box<dyn ContentHandle>, OsError> {
        let operation = OsOperation::OpenContent;
        let identity: FileIdentityInfo = self.identity(path, operation)?;
        let is_cloud_only = identity.attributes.is_cloud_only();
        let is_link = identity.reparse_tag.is_some();

        if is_cloud_only {
            return Err(os_error(operation, path, OsErrorKind::CloudNotExpanded));
        } // End of if is_cloud_only.

        if is_link {
            return Err(os_error(operation, path, OsErrorKind::ReparseNotFollowed));
        } // End of if is_link.

        let file: File = File::open(path).map_err(|source| io_error(operation, path, source))?;

        Ok(Box::new(SandboxHandle {
            file,
            size: identity.logical_size,
            path: path.to_path_buf(),
        }))
    } // End of fn open.
} // End of impl ContentReader for SandboxFileOps.

impl VolumeSource for SandboxFileOps<'_> {
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError> {
        Ok(Vec::new())
    } // End of fn volumes.

    fn metadata(&self, path: &Path) -> Result<EntryMetadata, OsError> {
        let operation = OsOperation::ReadMetadata;

        self.guard(path, operation)?;

        let metadata: fs::Metadata =
            fs::symlink_metadata(path).map_err(|source| io_error(operation, path, source))?;

        Ok(self.entry_metadata(path, &metadata))
    } // End of fn metadata.

    fn read_dir(&self, directory: &Path, cancel: &CancelToken) -> Result<DirListing, OsError> {
        let operation = OsOperation::ReadDirectory;

        self.guard(directory, operation)?;

        let mut listing = DirListing::default();
        let entries: fs::ReadDir =
            fs::read_dir(directory).map_err(|source| io_error(operation, directory, source))?;

        for entry in entries {
            if cancel.is_cancelled() {
                return Err(OsError::cancelled(
                    operation,
                    OsTarget::Path(directory.to_path_buf()),
                ));
            } // End of if cancelled.

            self.list_entry(entry, &mut listing);
        } // End of for entry.

        Ok(listing)
    } // End of fn read_dir.
} // End of impl VolumeSource for SandboxFileOps.

impl SandboxFileOps<'_> {
    /// Adds one directory entry to `listing`, or its error as an issue.
    fn list_entry(&self, entry: io::Result<fs::DirEntry>, listing: &mut DirListing) {
        let operation = OsOperation::ReadDirectory;
        let read: Result<EntryMetadata, (Option<OsString>, OsError)> = entry
            .map_err(|source| (None, io_error(operation, Path::new(""), source)))
            .and_then(|found| {
                let path: PathBuf = found.path();

                fs::symlink_metadata(&path)
                    .map(|metadata| self.entry_metadata(&path, &metadata))
                    .map_err(|source| (Some(found.file_name()), io_error(operation, &path, source)))
            });

        match read {
            Ok(metadata) => listing.entries.push(metadata),
            Err((name, error)) => listing.issues.push(EntryIssue { name, error }),
        } // End of match read.
    } // End of fn list_entry.
} // End of impl SandboxFileOps.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_paths_outside_the_sandbox() {
        let Ok(sandbox) = Sandbox::new("sandbox-fs-refuse") else {
            return;
        };
        let ops = SandboxFileOps::new(&sandbox);
        let outside: PathBuf = sandbox
            .path()
            .parent()
            .map(|parent| parent.join("not-in-sandbox"))
            .unwrap();
        let refused = ops
            .create_private_dir(&outside)
            .map_err(|error| error.kind());

        assert_eq!(refused, Err(OsErrorKind::AccessDenied));
        assert!(!outside.exists());
    }

    #[test]
    fn renames_inside_and_refuses_a_taken_target() {
        let Ok(sandbox) = Sandbox::new("sandbox-fs-rename") else {
            return;
        };
        let ops = SandboxFileOps::new(&sandbox);
        let first: PathBuf = sandbox.path().join("a.txt");
        let second: PathBuf = sandbox.path().join("b.txt");

        fs::write(&first, b"a").unwrap();
        fs::write(&second, b"b").unwrap();
        assert!(ops.rename_same_volume(&first, &second).is_err());
        fs::remove_file(&second).unwrap();
        ops.rename_same_volume(&first, &second).unwrap();
        assert_eq!(fs::read(&second).unwrap(), b"a");
    }
}
