//! In-memory fakes of the candor-os recovery traits (Recycle Bin reader, volume identity,
//! recovered-file writer, shadow copies, elevated sessions).
//!
//! The file-writing fakes ([`SandboxRecoveredFiles`], [`FakeShadowCopies`] copy-out and
//! [`SandboxFileReader`]) work only inside a [`Sandbox`] under `CANDOR_TEST_ROOT`: every path
//! is checked by [`Sandbox::check`] (traversal, device paths, junctions resolved) before
//! anything is created, and files are created with `create_new`, so nothing is overwritten.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use candor_os::{
    CancelToken, ContentHandle, ContentReader, ElevatedLink, ElevatedSessions, FileTime, OsError,
    OsErrorKind, OsOperation, OsTarget, RecoveredFileSink, RecoveredFileWriter, RecycleBinEntry,
    RecycleBinFolder, RecycleBinListing, RecycleBinReader, ShadowCopy, ShadowCopySource,
    VolumeIdentity, VolumeIdentityProbe, WideText,
};

use crate::sandbox::Sandbox;

/// Builds an [`OsError`] for `path`.
fn path_error(operation: OsOperation, path: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(operation, OsTarget::Path(path.to_path_buf()), kind)
} // End of fn path_error.

/// Maps an I/O error for `path`.
fn io_error(operation: OsOperation, path: &Path, source: io::Error) -> OsError {
    let kind: OsErrorKind = match source.kind() {
        io::ErrorKind::NotFound => OsErrorKind::NotFound,
        io::ErrorKind::PermissionDenied | io::ErrorKind::AlreadyExists => OsErrorKind::AccessDenied,
        _ => OsErrorKind::Other,
    }; // End of match kind.

    path_error(operation, path, kind).with_source(source)
} // End of fn io_error.

/// Resolves `path` inside the sandbox or refuses it.
fn checked(sandbox: &Sandbox, operation: OsOperation, path: &Path) -> Result<PathBuf, OsError> {
    sandbox
        .check(path)
        .map_err(|_| path_error(operation, path, OsErrorKind::AccessDenied))
} // End of fn checked.

/// A Recycle Bin listing held in memory; `undelete` calls are recorded, never performed.
#[derive(Debug, Default)]
pub struct FakeRecycleBinReader {
    folders: Vec<RecycleBinFolder>,
    entries: Vec<RecycleBinEntry>,
    issues: Vec<(PathBuf, OsErrorKind)>,
    undeleted: Mutex<Vec<(PathBuf, PathBuf, FileTime)>>,
} // End of struct FakeRecycleBinReader.

impl FakeRecycleBinReader {
    /// Creates an empty bin.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds a SID folder.
    pub fn add_folder(&mut self, folder: RecycleBinFolder) -> &mut Self {
        self.folders.push(folder);
        self
    } // End of fn add_folder.

    /// Adds an entry (`data_path` `None` makes an orphan `$I`).
    pub fn add_entry(&mut self, entry: RecycleBinEntry) -> &mut Self {
        self.entries.push(entry);
        self
    } // End of fn add_entry.

    /// Adds a listing issue for `path`.
    pub fn add_issue(&mut self, path: impl Into<PathBuf>, kind: OsErrorKind) -> &mut Self {
        self.issues.push((path.into(), kind));
        self
    } // End of fn add_issue.

    /// Every `undelete` call: (info path, original path, deletion time).
    #[must_use]
    pub fn undeleted(&self) -> Vec<(PathBuf, PathBuf, FileTime)> {
        self.undeleted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    } // End of fn undeleted.
} // End of impl FakeRecycleBinReader.

impl RecycleBinReader for FakeRecycleBinReader {
    fn list(&self, cancel: &CancelToken) -> Result<RecycleBinListing, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::ListRecycleBin,
                OsTarget::System,
            ));
        } // End of if is_cancelled.

        let issues: Vec<OsError> = self
            .issues
            .iter()
            .map(|(path, kind)| path_error(OsOperation::ListRecycleBin, path, *kind))
            .collect();

        Ok(RecycleBinListing {
            folders: self.folders.clone(),
            entries: self.entries.clone(),
            issues,
        })
    } // End of fn list.

    fn undelete(
        &self,
        entry: &RecycleBinEntry,
        original_path: &Path,
        deleted_at: FileTime,
    ) -> Result<(), OsError> {
        let call = (
            entry.info_path.clone(),
            original_path.to_path_buf(),
            deleted_at,
        );

        self.undeleted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(call);
        Ok(())
    } // End of fn undelete.
} // End of impl RecycleBinReader for FakeRecycleBinReader.

/// Volume identities by path prefix; junctions are prefix redirects resolved first.
#[derive(Debug, Default)]
pub struct FakeVolumeIdentity {
    by_prefix: Vec<(String, VolumeIdentity)>,
    redirects: Vec<(String, String)>,
    volumes: HashMap<String, VolumeIdentity>,
    queried: Mutex<Vec<PathBuf>>,
} // End of struct FakeVolumeIdentity.

impl FakeVolumeIdentity {
    /// Creates an empty probe (every path is unknown).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Paths under `prefix` (case-insensitive, `/` and `\` alike) live on `identity`.
    pub fn add_prefix(&mut self, prefix: impl AsRef<Path>, identity: VolumeIdentity) -> &mut Self {
        self.by_prefix
            .push((normalize(prefix.as_ref()), identity.clone()));
        self.volumes.insert(
            identity.volume_guid_path.to_string_lossy().to_lowercase(),
            identity,
        );
        self
    } // End of fn add_prefix.

    /// A junction or mount point: paths under `link` resolve under `target` first.
    pub fn add_redirect(&mut self, link: impl AsRef<Path>, target: impl AsRef<Path>) -> &mut Self {
        self.redirects
            .push((normalize(link.as_ref()), normalize(target.as_ref())));
        self
    } // End of fn add_redirect.

    /// Every path queried, in order.
    #[must_use]
    pub fn queried(&self) -> Vec<PathBuf> {
        self.queried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    } // End of fn queried.

    /// `path` after the longest matching redirect.
    fn resolve(&self, path: &str) -> String {
        let redirect: Option<&(String, String)> = self
            .redirects
            .iter()
            .filter(|(link, _)| is_under(path, link))
            .max_by_key(|(link, _)| link.len());

        match redirect {
            Some((link, target)) => {
                let rest: &str = path.get(link.len()..).unwrap_or_default();

                format!("{target}{rest}")
            }
            None => path.to_owned(),
        } // End of match redirect.
    } // End of fn resolve.
} // End of impl FakeVolumeIdentity.

/// Lowercase with `\` separators and no trailing separator.
fn normalize(path: &Path) -> String {
    let text: String = path.to_string_lossy().replace('/', "\\").to_lowercase();

    text.trim_end_matches('\\').to_owned()
} // End of fn normalize.

/// True when `path` is `prefix` or below it.
fn is_under(path: &str, prefix: &str) -> bool {
    let rest: Option<&str> = path.strip_prefix(prefix);

    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
} // End of fn is_under.

impl VolumeIdentityProbe for FakeVolumeIdentity {
    fn identify_path(&self, path: &Path) -> Result<VolumeIdentity, OsError> {
        self.queried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path.to_path_buf());

        let resolved: String = self.resolve(&normalize(path));
        let found: Option<&(String, VolumeIdentity)> = self
            .by_prefix
            .iter()
            .filter(|(prefix, _)| is_under(&resolved, prefix))
            .max_by_key(|(prefix, _)| prefix.len());

        found.map(|(_, identity)| identity.clone()).ok_or_else(|| {
            path_error(
                OsOperation::QueryVolumeIdentity,
                path,
                OsErrorKind::NotFound,
            )
        })
    } // End of fn identify_path.

    fn identify_volume(&self, volume: &WideText) -> Result<VolumeIdentity, OsError> {
        let key: String = volume.to_string_lossy().to_lowercase();

        self.volumes.get(&key).cloned().ok_or_else(|| {
            OsError::new(
                OsOperation::QueryVolumeIdentity,
                OsTarget::Volume(volume.to_string_lossy()),
                OsErrorKind::NotFound,
            )
        })
    } // End of fn identify_volume.
} // End of impl VolumeIdentityProbe for FakeVolumeIdentity.

/// A [`RecoveredFileWriter`] over a sandbox folder: refuses any path outside it and never
/// overwrites. Records every created file.
#[derive(Debug)]
pub struct SandboxRecoveredFiles {
    sandbox: Arc<Sandbox>,
    created: Arc<Mutex<Vec<PathBuf>>>,
    fail_after_bytes: Option<u64>,
} // End of struct SandboxRecoveredFiles.

impl SandboxRecoveredFiles {
    /// Writes inside `sandbox`.
    #[must_use]
    pub fn new(sandbox: Arc<Sandbox>) -> Self {
        Self {
            sandbox,
            created: Arc::new(Mutex::new(Vec::new())),
            fail_after_bytes: None,
        }
    } // End of fn new.

    /// Makes every sink fail once it has written `limit` bytes (a full disk).
    #[must_use]
    pub fn failing_after(mut self, limit: u64) -> Self {
        self.fail_after_bytes = Some(limit);
        self
    } // End of fn failing_after.

    /// Every file created, in order.
    #[must_use]
    pub fn created(&self) -> Vec<PathBuf> {
        self.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    } // End of fn created.
} // End of impl SandboxRecoveredFiles.

impl RecoveredFileWriter for SandboxRecoveredFiles {
    fn ensure_directory(&self, path: &Path) -> Result<(), OsError> {
        let resolved: PathBuf = checked(&self.sandbox, OsOperation::WriteRecoveredFile, path)?;

        std::fs::create_dir_all(&resolved)
            .map_err(|source| io_error(OsOperation::WriteRecoveredFile, path, source))
    } // End of fn ensure_directory.

    fn exists(&self, path: &Path) -> Result<bool, OsError> {
        let resolved: PathBuf = checked(&self.sandbox, OsOperation::WriteRecoveredFile, path)?;

        resolved
            .try_exists()
            .map_err(|source| io_error(OsOperation::WriteRecoveredFile, path, source))
    } // End of fn exists.

    fn create_new(&self, path: &Path) -> Result<Box<dyn RecoveredFileSink>, OsError> {
        let resolved: PathBuf = checked(&self.sandbox, OsOperation::WriteRecoveredFile, path)?;
        let file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&resolved)
            .map_err(|source| io_error(OsOperation::WriteRecoveredFile, path, source))?;

        self.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(resolved.clone());
        Ok(Box::new(SandboxSink {
            file,
            path: resolved,
            written: 0,
            limit: self.fail_after_bytes,
        }))
    } // End of fn create_new.
} // End of impl RecoveredFileWriter for SandboxRecoveredFiles.

/// One file being written.
#[derive(Debug)]
struct SandboxSink {
    file: File,
    path: PathBuf,
    written: u64,
    limit: Option<u64>,
} // End of struct SandboxSink.

impl RecoveredFileSink for SandboxSink {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), OsError> {
        let added: u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let total: u64 = self.written.saturating_add(added);
        let is_full = self.limit.is_some_and(|limit| total > limit);

        if is_full {
            return Err(path_error(
                OsOperation::WriteRecoveredFile,
                &self.path,
                OsErrorKind::Other,
            ));
        } // End of if is_full.

        self.file
            .write_all(bytes)
            .map_err(|source| io_error(OsOperation::WriteRecoveredFile, &self.path, source))?;
        self.written = total;
        Ok(())
    } // End of fn write_all.

    fn finish(self: Box<Self>) -> Result<(), OsError> {
        self.file
            .sync_all()
            .map_err(|source| io_error(OsOperation::WriteRecoveredFile, &self.path, source))
    } // End of fn finish.
} // End of impl RecoveredFileSink for SandboxSink.

/// A [`ContentReader`] over real files inside a sandbox (reads back what a restore wrote).
#[derive(Debug)]
pub struct SandboxFileReader {
    sandbox: Arc<Sandbox>,
} // End of struct SandboxFileReader.

impl SandboxFileReader {
    /// Reads inside `sandbox`.
    #[must_use]
    pub fn new(sandbox: Arc<Sandbox>) -> Self {
        Self { sandbox }
    } // End of fn new.
} // End of impl SandboxFileReader.

impl ContentReader for SandboxFileReader {
    fn open(&self, path: &Path) -> Result<Box<dyn ContentHandle>, OsError> {
        let resolved: PathBuf = checked(&self.sandbox, OsOperation::OpenContent, path)?;
        let file: File = File::open(&resolved)
            .map_err(|source| io_error(OsOperation::OpenContent, path, source))?;
        let size: u64 = file
            .metadata()
            .map_err(|source| io_error(OsOperation::OpenContent, path, source))?
            .len();

        Ok(Box::new(FileHandle {
            file,
            path: resolved,
            size,
        }))
    } // End of fn open.
} // End of impl ContentReader for SandboxFileReader.

/// An open sandbox file.
#[derive(Debug)]
struct FileHandle {
    file: File,
    path: PathBuf,
    size: u64,
} // End of struct FileHandle.

impl ContentHandle for FileHandle {
    fn size(&self) -> u64 {
        self.size
    } // End of fn size.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, OsError> {
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|source| io_error(OsOperation::ReadContent, &self.path, source))?;
        self.file
            .read(buffer)
            .map_err(|source| io_error(OsOperation::ReadContent, &self.path, source))
    } // End of fn read_at.
} // End of impl ContentHandle for FileHandle.

/// Shadow copies held in memory; `copy_out` writes into a sandbox with `create_new`.
#[derive(Debug)]
pub struct FakeShadowCopies {
    copies: Vec<ShadowCopy>,
    files: HashMap<(String, String), Vec<u8>>,
    sandbox: Arc<Sandbox>,
    needs_elevation: bool,
} // End of struct FakeShadowCopies.

impl FakeShadowCopies {
    /// No shadow copies; copies go into `sandbox`.
    #[must_use]
    pub fn new(sandbox: Arc<Sandbox>) -> Self {
        Self {
            copies: Vec::new(),
            files: HashMap::new(),
            sandbox,
            needs_elevation: false,
        }
    } // End of fn new.

    /// Adds a shadow copy.
    pub fn add_copy(&mut self, copy: ShadowCopy) -> &mut Self {
        self.copies.push(copy);
        self
    } // End of fn add_copy.

    /// Adds a file inside the shadow copy `device`.
    pub fn add_file(
        &mut self,
        device: &WideText,
        relative_path: &WideText,
        bytes: Vec<u8>,
    ) -> &mut Self {
        let key = (key_text(device), key_text(relative_path));

        self.files.insert(key, bytes);
        self
    } // End of fn add_file.

    /// Makes every call fail with [`OsErrorKind::NeedsElevation`] (an unelevated user).
    pub fn require_elevation(&mut self) -> &mut Self {
        self.needs_elevation = true;
        self
    } // End of fn require_elevation.

    /// Refuses when elevation is required.
    fn check_elevation(&self, operation: OsOperation) -> Result<(), OsError> {
        let is_refused = self.needs_elevation;

        if is_refused {
            return Err(OsError::new(
                operation,
                OsTarget::System,
                OsErrorKind::NeedsElevation,
            ));
        } // End of if is_refused.

        Ok(())
    } // End of fn check_elevation.
} // End of impl FakeShadowCopies.

/// A case-insensitive key.
fn key_text(text: &WideText) -> String {
    text.to_string_lossy().to_lowercase()
} // End of fn key_text.

impl ShadowCopySource for FakeShadowCopies {
    fn list(&self, cancel: &CancelToken) -> Result<Vec<ShadowCopy>, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::ListShadowCopies,
                OsTarget::System,
            ));
        } // End of if is_cancelled.

        self.check_elevation(OsOperation::ListShadowCopies)?;
        Ok(self.copies.clone())
    } // End of fn list.

    fn copy_out(
        &self,
        shadow: &ShadowCopy,
        relative_path: &WideText,
        destination: &Path,
        cancel: &CancelToken,
    ) -> Result<u64, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::CopyFromShadowCopy,
                OsTarget::Path(destination.to_path_buf()),
            ));
        } // End of if is_cancelled.

        self.check_elevation(OsOperation::CopyFromShadowCopy)?;

        let key = (key_text(&shadow.device), key_text(relative_path));
        let bytes: &Vec<u8> = self.files.get(&key).ok_or_else(|| {
            path_error(
                OsOperation::CopyFromShadowCopy,
                destination,
                OsErrorKind::NotFound,
            )
        })?;
        let resolved: PathBuf =
            checked(&self.sandbox, OsOperation::CopyFromShadowCopy, destination)?;
        let mut file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&resolved)
            .map_err(|source| io_error(OsOperation::CopyFromShadowCopy, destination, source))?;

        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|source| io_error(OsOperation::CopyFromShadowCopy, destination, source))?;
        Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
    } // End of fn copy_out.
} // End of impl ShadowCopySource for FakeShadowCopies.

/// The frames one fake session exchanged.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SessionLog {
    /// The request that opened the session.
    pub request: Vec<u8>,
    /// Every frame the user process sent.
    pub sent: Vec<Vec<u8>>,
} // End of struct SessionLog.

/// Scripted elevated sessions: each `open_session` takes the next script of reply frames.
#[derive(Debug, Default)]
pub struct FakeElevatedSessions {
    scripts: Mutex<VecDeque<Vec<Vec<u8>>>>,
    sessions: Arc<Mutex<Vec<SessionLog>>>,
    refuse: bool,
} // End of struct FakeElevatedSessions.

impl FakeElevatedSessions {
    /// No scripts: every session ends at once.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Queues the reply frames of the next session.
    pub fn add_session(&mut self, replies: Vec<Vec<u8>>) -> &mut Self {
        self.scripts
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(replies);
        self
    } // End of fn add_session.

    /// Makes every session refused as if the user declined elevation.
    pub fn refuse_elevation(&mut self) -> &mut Self {
        self.refuse = true;
        self
    } // End of fn refuse_elevation.

    /// Every session opened, in order.
    #[must_use]
    pub fn sessions(&self) -> Vec<SessionLog> {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    } // End of fn sessions.
} // End of impl FakeElevatedSessions.

impl ElevatedSessions for FakeElevatedSessions {
    fn open_session(
        &self,
        request: &[u8],
        cancel: &CancelToken,
    ) -> Result<Box<dyn ElevatedLink>, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(OsOperation::Elevate, OsTarget::System));
        } // End of if is_cancelled.

        if self.refuse {
            return Err(OsError::new(
                OsOperation::Elevate,
                OsTarget::System,
                OsErrorKind::NeedsElevation,
            ));
        } // End of if refuse.

        let replies: Vec<Vec<u8>> = self
            .scripts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or_default();
        let index: usize = {
            let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);

            sessions.push(SessionLog {
                request: request.to_vec(),
                sent: Vec::new(),
            });
            sessions.len().saturating_sub(1)
        };

        Ok(Box::new(FakeLink {
            replies: replies.into(),
            sessions: Arc::clone(&self.sessions),
            index,
        }))
    } // End of fn open_session.
} // End of impl ElevatedSessions for FakeElevatedSessions.

/// One scripted session.
#[derive(Debug)]
struct FakeLink {
    replies: VecDeque<Vec<u8>>,
    sessions: Arc<Mutex<Vec<SessionLog>>>,
    index: usize,
} // End of struct FakeLink.

impl ElevatedLink for FakeLink {
    fn send(&mut self, frame: &[u8]) -> Result<(), OsError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(log) = sessions.get_mut(self.index) {
            log.sent.push(frame.to_vec());
        } // End of if let log.

        Ok(())
    } // End of fn send.

    fn receive(&mut self, limit: usize) -> Result<Vec<u8>, OsError> {
        let reply: Vec<u8> = self.replies.pop_front().ok_or_else(|| {
            OsError::new(OsOperation::PipeIo, OsTarget::System, OsErrorKind::NotFound)
        })?;
        let is_too_large = reply.len() > limit;

        if is_too_large {
            return Err(OsError::new(
                OsOperation::PipeIo,
                OsTarget::System,
                OsErrorKind::InvalidData,
            ));
        } // End of if is_too_large.

        Ok(reply)
    } // End of fn receive.
} // End of impl ElevatedLink for FakeLink.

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
    fn longest_prefix_and_redirect_win() {
        let mut probe = FakeVolumeIdentity::new();
        probe
            .add_prefix("D:\\", identity("vol-d", &[1]))
            .add_prefix("E:\\", identity("vol-e", &[2]))
            .add_prefix("E:\\mnt\\inner", identity("vol-f", &[3]))
            .add_redirect("E:\\link", "D:\\data");

        assert_eq!(
            probe.identify_path(Path::new("e:/x")).unwrap(),
            identity("vol-e", &[2])
        );
        assert_eq!(
            probe.identify_path(Path::new("E:\\mnt\\inner\\a")).unwrap(),
            identity("vol-f", &[3])
        );
        assert_eq!(
            probe.identify_path(Path::new("E:\\link\\a")).unwrap(),
            identity("vol-d", &[1])
        );
        assert!(probe.identify_path(Path::new("Z:\\x")).is_err());
        assert_eq!(probe.queried().len(), 4);
    }

    #[test]
    fn scripted_session_replies_in_order_and_logs_frames() {
        let mut sessions = FakeElevatedSessions::new();
        sessions.add_session(vec![b"one".to_vec(), b"two".to_vec()]);
        let cancel = CancelToken::new();

        let mut link = sessions.open_session(b"req", &cancel).unwrap();
        link.send(b"read").unwrap();

        assert_eq!(link.receive(16).unwrap(), b"one");
        assert!(link.receive(2).is_err());
        assert_eq!(sessions.sessions()[0].sent, vec![b"read".to_vec()]);
        assert_eq!(sessions.sessions()[0].request, b"req");
    }

    #[test]
    fn refused_elevation_opens_nothing() {
        let mut sessions = FakeElevatedSessions::new();
        sessions.refuse_elevation();

        let error = sessions
            .open_session(b"req", &CancelToken::new())
            .err()
            .unwrap();

        assert_eq!(error.kind(), OsErrorKind::NeedsElevation);
        assert!(sessions.sessions().is_empty());
    }
}
