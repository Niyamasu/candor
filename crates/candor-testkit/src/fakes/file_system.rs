//! [`FakeFileSystem`]: an in-memory volume implementing [`FileIdentity`], [`FileOperations`],
//! [`ContentReader`] and [`VolumeSource`], for quarantine property tests.
//!
//! Paths map to nodes (file, folder or symbolic link) holding content, a stable file key,
//! attributes, times, SDDL and stream names. Renames keep the key and move a folder's whole
//! subtree, like NTFS; nothing ever touches the real disk.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{
    CancelToken, CapturedMetadata, ContentHandle, ContentReader, DirListing, EntryMetadata,
    FileAttributes, FileId, FileIdentity, FileIdentityInfo, FileKey, FileOperations, FileTime,
    MediaKind, MetadataApplied, OsError, OsErrorKind, OsOperation, OsTarget, ReparseTag,
    StreamInfo, Timestamps, VolumeInfo, VolumeSerial, VolumeSource,
};

/// Bytes per allocation unit of the fake volume.
const CLUSTER_BYTES: u64 = 4096;

/// What a fake node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FakeNodeKind {
    /// A regular file.
    File,
    /// A folder.
    Directory,
    /// A symbolic link (never followed).
    Symlink,
} // End of enum FakeNodeKind.

/// One file-system object.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    kind: FakeNodeKind,
    content: Vec<u8>,
    key: FileKey,
    attributes: FileAttributes,
    times: Timestamps,
    sddl: Option<String>,
    streams: Vec<StreamInfo>,
    link_count: u32,
} // End of struct Node.

/// The fake's mutable state.
#[derive(Debug)]
struct State {
    root: PathBuf,
    volume: VolumeSerial,
    nodes: BTreeMap<PathBuf, Node>,
    next_id: u128,
    refused: BTreeSet<PathBuf>,
} // End of struct State.

/// An in-memory volume.
#[derive(Debug)]
pub struct FakeFileSystem {
    state: Mutex<State>,
} // End of struct FakeFileSystem.

/// Builds an [`OsError`] for `path`.
fn error(operation: OsOperation, path: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(operation, OsTarget::Path(path.to_path_buf()), kind)
} // End of fn error.

impl FakeFileSystem {
    /// A volume whose root folder is `root` (for example `F:\`) with volume serial `serial`.
    #[must_use]
    pub fn new(root: &Path, serial: u64) -> Self {
        let mut state = State {
            root: root.to_path_buf(),
            volume: VolumeSerial(serial),
            nodes: BTreeMap::new(),
            next_id: 1,
            refused: BTreeSet::new(),
        };
        let root_node: Node = state.new_node(FakeNodeKind::Directory, Vec::new());

        state.nodes.insert(root.to_path_buf(), root_node);
        Self {
            state: Mutex::new(state),
        }
    } // End of fn new.

    /// Locks the state, keeping it after a panic in another test thread.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    } // End of fn state.

    /// Creates folder `path` and its missing parents.
    ///
    /// # Errors
    ///
    /// When a parent is a file.
    pub fn add_dir(&self, path: &Path) -> Result<(), OsError> {
        self.state().make_dirs(path, OsOperation::CreateDirectory)
    } // End of fn add_dir.

    /// Creates file `path` with `content` (parents included) and returns its key.
    ///
    /// # Errors
    ///
    /// When the path exists or a parent is a file.
    pub fn add_file(&self, path: &Path, content: &[u8]) -> Result<FileKey, OsError> {
        self.state()
            .add_leaf(path, FakeNodeKind::File, content.to_vec())
    } // End of fn add_file.

    /// Creates a symbolic link at `path` (its target is irrelevant: links are never followed).
    ///
    /// # Errors
    ///
    /// When the path exists or a parent is a file.
    pub fn add_symlink(&self, path: &Path) -> Result<FileKey, OsError> {
        self.state()
            .add_leaf(path, FakeNodeKind::Symlink, Vec::new())
    } // End of fn add_symlink.

    /// Sets the attribute bits of `path` (the folder and reparse bits are kept as they are).
    pub fn set_attributes(&self, path: &Path, attributes: u32) {
        if let Some(node) = self.state().nodes.get_mut(path) {
            let kept: u32 =
                node.attributes.0 & (FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT);

            node.attributes = FileAttributes(attributes | kept);
        } // End of if let node.
    } // End of fn set_attributes.

    /// Sets the SDDL of `path`.
    pub fn set_sddl(&self, path: &Path, sddl: &str) {
        if let Some(node) = self.state().nodes.get_mut(path) {
            node.sddl = Some(sddl.to_owned());
        } // End of if let node.
    } // End of fn set_sddl.

    /// Sets the times of `path`.
    pub fn set_times(&self, path: &Path, times: Timestamps) {
        if let Some(node) = self.state().nodes.get_mut(path) {
            node.times = times;
        } // End of if let node.
    } // End of fn set_times.

    /// Sets the hard-link count `path` reports (no other names are created).
    pub fn set_link_count(&self, path: &Path, link_count: u32) {
        if let Some(node) = self.state().nodes.get_mut(path) {
            node.link_count = link_count;
        } // End of if let node.
    } // End of fn set_link_count.

    /// Adds an alternate data stream name to `path` (recorded and copied, never read).
    pub fn add_stream(&self, path: &Path, name: &str, size: u64) {
        if let Some(node) = self.state().nodes.get_mut(path) {
            node.streams.push(StreamInfo {
                name: OsString::from(name),
                size,
            });
        } // End of if let node.
    } // End of fn add_stream.

    /// Makes every operation that changes `path` fail with `AccessDenied`.
    pub fn refuse(&self, path: &Path) {
        self.state().refused.insert(path.to_path_buf());
    } // End of fn refuse.

    /// Lifts [`FakeFileSystem::refuse`].
    pub fn allow(&self, path: &Path) {
        self.state().refused.remove(path);
    } // End of fn allow.

    /// The content of file `path`.
    #[must_use]
    pub fn content(&self, path: &Path) -> Option<Vec<u8>> {
        self.state()
            .nodes
            .get(path)
            .map(|node| node.content.clone())
    } // End of fn content.

    /// True when something exists at `path`.
    #[must_use]
    pub fn exists(&self, path: &Path) -> bool {
        self.state().nodes.contains_key(path)
    } // End of fn exists.

    /// The kind of the node at `path`.
    #[must_use]
    pub fn kind(&self, path: &Path) -> Option<FakeNodeKind> {
        self.state().nodes.get(path).map(|node| node.kind)
    } // End of fn kind.

    /// The key of the node at `path`.
    #[must_use]
    pub fn key(&self, path: &Path) -> Option<FileKey> {
        self.state().nodes.get(path).map(|node| node.key)
    } // End of fn key.

    /// Every path, sorted.
    #[must_use]
    pub fn paths(&self) -> Vec<PathBuf> {
        self.state().nodes.keys().cloned().collect()
    } // End of fn paths.
} // End of impl FakeFileSystem.

impl State {
    /// A fresh node with the next key.
    fn new_node(&mut self, kind: FakeNodeKind, content: Vec<u8>) -> Node {
        let id: u128 = self.next_id;
        let stamp: u64 = u64::try_from(id).unwrap_or(u64::MAX).saturating_add(1_000);
        let attributes: u32 = match kind {
            FakeNodeKind::File => FileAttributes::ARCHIVE,
            FakeNodeKind::Directory => FileAttributes::DIRECTORY,
            FakeNodeKind::Symlink => FileAttributes::REPARSE_POINT,
        }; // End of match kind.

        self.next_id = id.saturating_add(1);
        Node {
            kind,
            content,
            key: FileKey {
                volume: self.volume,
                file: FileId(id),
            },
            attributes: FileAttributes(attributes),
            times: Timestamps {
                created: Some(FileTime(stamp)),
                last_write: Some(FileTime(stamp.saturating_add(1))),
                last_access: Some(FileTime(stamp.saturating_add(2))),
            },
            sddl: None,
            streams: Vec::new(),
            link_count: 1,
        }
    } // End of fn new_node.

    /// The node at `path`, or `NotFound`.
    fn node(&self, path: &Path, operation: OsOperation) -> Result<&Node, OsError> {
        self.nodes
            .get(path)
            .ok_or_else(|| error(operation, path, OsErrorKind::NotFound))
    } // End of fn node.

    /// Refuses a path the test marked, or one on another volume.
    fn check_writable(&self, path: &Path, operation: OsOperation) -> Result<(), OsError> {
        let is_refused = self.refused.contains(path);
        let is_on_volume = path.starts_with(&self.root);

        if is_refused {
            return Err(error(operation, path, OsErrorKind::AccessDenied));
        } // End of if is_refused.

        if !is_on_volume {
            return Err(error(operation, path, OsErrorKind::Unsupported));
        } // End of if not is_on_volume.

        Ok(())
    } // End of fn check_writable.

    /// True when `path` is an existing folder.
    fn is_dir(&self, path: &Path) -> bool {
        self.nodes
            .get(path)
            .is_some_and(|node| node.kind == FakeNodeKind::Directory)
    } // End of fn is_dir.

    /// Creates `path` and its missing parents as folders.
    fn make_dirs(&mut self, path: &Path, operation: OsOperation) -> Result<(), OsError> {
        self.check_writable(path, operation)?;

        let mut missing: Vec<PathBuf> = Vec::new();

        for ancestor in path.ancestors() {
            let Some(node) = self.nodes.get(ancestor) else {
                missing.push(ancestor.to_path_buf());
                continue;
            }; // End of let-else node.
            let is_folder = node.kind == FakeNodeKind::Directory;

            if !is_folder {
                return Err(error(operation, ancestor, OsErrorKind::InvalidData));
            } // End of if not is_folder.

            break;
        } // End of for ancestor.

        for folder in missing.into_iter().rev() {
            let node: Node = self.new_node(FakeNodeKind::Directory, Vec::new());

            self.nodes.insert(folder, node);
        } // End of for folder.

        Ok(())
    } // End of fn make_dirs.

    /// Adds a file or link at `path` with its parents.
    fn add_leaf(
        &mut self,
        path: &Path,
        kind: FakeNodeKind,
        content: Vec<u8>,
    ) -> Result<FileKey, OsError> {
        let operation = OsOperation::CopyFile;
        let is_taken = self.nodes.contains_key(path);

        if is_taken {
            return Err(error(operation, path, OsErrorKind::Other));
        } // End of if is_taken.

        if let Some(parent) = path.parent() {
            self.make_dirs(parent, operation)?;
        } // End of if let parent.

        let node: Node = self.new_node(kind, content);
        let key: FileKey = node.key;

        self.nodes.insert(path.to_path_buf(), node);
        Ok(key)
    } // End of fn add_leaf.

    /// Refuses a target that exists or whose parent is not a folder.
    fn check_new_target(&self, to: &Path, operation: OsOperation) -> Result<(), OsError> {
        let is_taken = self.nodes.contains_key(to);
        let has_parent_folder = to.parent().is_some_and(|parent| self.is_dir(parent));

        self.check_writable(to, operation)?;

        if is_taken {
            return Err(error(operation, to, OsErrorKind::Other));
        } // End of if is_taken.

        if !has_parent_folder {
            return Err(error(operation, to, OsErrorKind::NotFound));
        } // End of if not has_parent_folder.

        Ok(())
    } // End of fn check_new_target.

    /// Moves `from` and its subtree to `to`.
    fn rename(&mut self, from: &Path, to: &Path) -> Result<(), OsError> {
        let operation = OsOperation::MoveFile;
        let is_into_itself = to.starts_with(from);

        self.node(from, operation)?;
        self.check_writable(from, operation)?;
        self.check_new_target(to, operation)?;

        if is_into_itself {
            return Err(error(operation, to, OsErrorKind::InvalidData));
        } // End of if is_into_itself.

        let moved: Vec<PathBuf> = self
            .nodes
            .keys()
            .filter(|path| path.starts_with(from))
            .cloned()
            .collect();

        for old in moved {
            let suffix: PathBuf = old
                .strip_prefix(from)
                .map(Path::to_path_buf)
                .unwrap_or_default();

            if let Some(node) = self.nodes.remove(&old) {
                self.nodes.insert(to.join(suffix), node);
            } // End of if let node.
        } // End of for old.

        Ok(())
    } // End of fn rename.

    /// The identity of `path`.
    fn identity(&self, path: &Path, operation: OsOperation) -> Result<FileIdentityInfo, OsError> {
        let node: &Node = self.node(path, operation)?;
        let logical_size: u64 = u64::try_from(node.content.len()).unwrap_or(u64::MAX);
        let allocated_size: u64 = logical_size
            .div_ceil(CLUSTER_BYTES)
            .saturating_mul(CLUSTER_BYTES);
        let reparse_tag: Option<ReparseTag> =
            (node.kind == FakeNodeKind::Symlink).then_some(ReparseTag(ReparseTag::SYMLINK));

        Ok(FileIdentityInfo {
            key: node.key,
            final_path: path.to_path_buf(),
            link_count: node.link_count,
            attributes: node.attributes,
            reparse_tag,
            logical_size,
            allocated_size: Some(allocated_size),
            times: node.times,
        })
    } // End of fn identity.

    /// The listing entry of `path`.
    fn entry(&self, path: &Path) -> Result<EntryMetadata, OsError> {
        let info: FileIdentityInfo = self.identity(path, OsOperation::ReadMetadata)?;
        let name: OsString = path.file_name().map(OsString::from).unwrap_or_default();

        Ok(EntryMetadata {
            name,
            file_key: Some(info.key),
            logical_size: info.logical_size,
            allocated_size: info.allocated_size,
            attributes: info.attributes,
            reparse_tag: info.reparse_tag,
            times: info.times,
            link_count: Some(info.link_count),
        })
    } // End of fn entry.
} // End of impl State.

impl FileIdentity for FakeFileSystem {
    fn identify(&self, path: &Path) -> Result<FileIdentityInfo, OsError> {
        self.state().identity(path, OsOperation::IdentifyFile)
    } // End of fn identify.
} // End of impl FileIdentity for FakeFileSystem.

impl FileOperations for FakeFileSystem {
    fn capture(&self, path: &Path) -> Result<CapturedMetadata, OsError> {
        let state = self.state();
        let identity: FileIdentityInfo = state.identity(path, OsOperation::CaptureMetadata)?;
        let node: &Node = state.node(path, OsOperation::CaptureMetadata)?;

        Ok(CapturedMetadata {
            identity,
            sddl: node.sddl.clone(),
            sacl_captured: false,
            streams: node.streams.clone(),
        })
    } // End of fn capture.

    fn rename_same_volume(&self, from: &Path, to: &Path) -> Result<(), OsError> {
        self.state().rename(from, to)
    } // End of fn rename_same_volume.

    fn copy_new(&self, from: &Path, to: &Path) -> Result<(), OsError> {
        let operation = OsOperation::CopyFile;
        let mut state = self.state();
        let source: Node = state.node(from, operation)?.clone();
        let is_file = source.kind == FakeNodeKind::File;

        if !is_file {
            return Err(error(operation, from, OsErrorKind::Unsupported));
        } // End of if not is_file.

        state.check_new_target(to, operation)?;

        let mut copy: Node = state.new_node(FakeNodeKind::File, source.content);

        copy.attributes = source.attributes;
        copy.streams = source.streams;
        state.nodes.insert(to.to_path_buf(), copy);
        Ok(())
    } // End of fn copy_new.

    fn apply_metadata(
        &self,
        path: &Path,
        metadata: &CapturedMetadata,
    ) -> Result<MetadataApplied, OsError> {
        let operation = OsOperation::ApplyMetadata;
        let mut state = self.state();

        state.check_writable(path, operation)?;

        let node: &mut Node = state
            .nodes
            .get_mut(path)
            .ok_or_else(|| error(operation, path, OsErrorKind::NotFound))?;
        let kept: u32 =
            node.attributes.0 & (FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT);
        let has_sddl = metadata.sddl.is_some();

        node.times = metadata.identity.times;
        node.attributes = FileAttributes(metadata.identity.attributes.0 | kept);

        if has_sddl {
            node.sddl.clone_from(&metadata.sddl);
        } // End of if has_sddl.

        Ok(MetadataApplied {
            times: true,
            attributes: true,
            dacl: has_sddl,
            owner: false,
        })
    } // End of fn apply_metadata.

    fn create_private_dir(&self, path: &Path) -> Result<(), OsError> {
        let mut state = self.state();

        state.make_dirs(path, OsOperation::CreateDirectory)?;

        if let Some(node) = state.nodes.get_mut(path) {
            node.attributes = FileAttributes(node.attributes.0 | FileAttributes::HIDDEN);
        } // End of if let node.

        Ok(())
    } // End of fn create_private_dir.

    fn delete_permanently(&self, path: &Path) -> Result<(), OsError> {
        let operation = OsOperation::DeleteFile;
        let mut state = self.state();
        let is_folder = state.node(path, operation)?.kind == FakeNodeKind::Directory;
        let has_children = state.nodes.keys().any(|other| other.parent() == Some(path));

        state.check_writable(path, operation)?;

        if is_folder && has_children {
            return Err(error(operation, path, OsErrorKind::Other));
        } // End of if folder not empty.

        state.nodes.remove(path);
        Ok(())
    } // End of fn delete_permanently.
} // End of impl FileOperations for FakeFileSystem.

/// An open fake file.
#[derive(Debug)]
struct FakeHandle {
    content: Vec<u8>,
} // End of struct FakeHandle.

impl ContentHandle for FakeHandle {
    fn size(&self) -> u64 {
        u64::try_from(self.content.len()).unwrap_or(u64::MAX)
    } // End of fn size.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, OsError> {
        let start: usize = usize::try_from(offset).unwrap_or(usize::MAX);
        let rest: &[u8] = self.content.get(start..).unwrap_or_default();
        let count: usize = rest.len().min(buffer.len());
        let source: &[u8] = rest.get(..count).unwrap_or_default();
        let target: &mut [u8] = buffer.get_mut(..count).unwrap_or_default();

        target.copy_from_slice(source);
        Ok(count)
    } // End of fn read_at.
} // End of impl ContentHandle for FakeHandle.

impl ContentReader for FakeFileSystem {
    fn open(&self, path: &Path) -> Result<Box<dyn ContentHandle>, OsError> {
        let operation = OsOperation::OpenContent;
        let state = self.state();
        let node: &Node = state.node(path, operation)?;
        let is_cloud_only = node.attributes.is_cloud_only();
        let is_file = node.kind == FakeNodeKind::File;

        if is_cloud_only {
            return Err(error(operation, path, OsErrorKind::CloudNotExpanded));
        } // End of if is_cloud_only.

        if !is_file {
            return Err(error(operation, path, OsErrorKind::ReparseNotFollowed));
        } // End of if not is_file.

        Ok(Box::new(FakeHandle {
            content: node.content.clone(),
        }))
    } // End of fn open.
} // End of impl ContentReader for FakeFileSystem.

impl VolumeSource for FakeFileSystem {
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError> {
        let state = self.state();

        Ok(vec![VolumeInfo {
            id: state.root.display().to_string(),
            mount_points: vec![state.root.clone()],
            label: None,
            file_system: "FAKE".to_owned(),
            serial: Some(state.volume),
            total_bytes: 0,
            free_bytes: 0,
            available_bytes: 0,
            cluster_size: Some(CLUSTER_BYTES),
            media: MediaKind::Fixed,
            is_system: false,
        }])
    } // End of fn volumes.

    fn metadata(&self, path: &Path) -> Result<EntryMetadata, OsError> {
        self.state().entry(path)
    } // End of fn metadata.

    fn read_dir(&self, directory: &Path, cancel: &CancelToken) -> Result<DirListing, OsError> {
        let operation = OsOperation::ReadDirectory;
        let state = self.state();
        let is_folder = state.is_dir(directory);

        if cancel.is_cancelled() {
            return Err(OsError::cancelled(
                operation,
                OsTarget::Path(directory.to_path_buf()),
            ));
        } // End of if cancelled.

        if !is_folder {
            return Err(error(operation, directory, OsErrorKind::NotFound));
        } // End of if not is_folder.

        let mut listing = DirListing::default();

        for path in state.nodes.keys() {
            let is_child = path.parent() == Some(directory) && path != directory;

            if is_child {
                listing.entries.push(state.entry(path)?);
            } // End of if is_child.
        } // End of for path.

        Ok(listing)
    } // End of fn read_dir.
} // End of impl VolumeSource for FakeFileSystem.

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        PathBuf::from(r"F:\")
    }

    #[test]
    fn rename_keeps_the_key_and_moves_the_subtree() {
        let fs = FakeFileSystem::new(&root(), 7);
        let key = fs.add_file(Path::new(r"F:\a\b\c.txt"), b"x").unwrap();

        fs.rename_same_volume(Path::new(r"F:\a"), Path::new(r"F:\z"))
            .unwrap();

        assert_eq!(fs.key(Path::new(r"F:\z\b\c.txt")), Some(key));
        assert!(!fs.exists(Path::new(r"F:\a\b\c.txt")));
    }

    #[test]
    fn rename_refuses_a_taken_target() {
        let fs = FakeFileSystem::new(&root(), 7);

        fs.add_file(Path::new(r"F:\a"), b"1").unwrap();
        fs.add_file(Path::new(r"F:\b"), b"2").unwrap();

        assert!(
            fs.rename_same_volume(Path::new(r"F:\a"), Path::new(r"F:\b"))
                .is_err()
        );
    }

    #[test]
    fn delete_refuses_a_folder_with_children() {
        let fs = FakeFileSystem::new(&root(), 7);

        fs.add_file(Path::new(r"F:\d\x"), b"1").unwrap();

        assert!(fs.delete_permanently(Path::new(r"F:\d")).is_err());
        fs.delete_permanently(Path::new(r"F:\d\x")).unwrap();
        fs.delete_permanently(Path::new(r"F:\d")).unwrap();
        assert!(!fs.exists(Path::new(r"F:\d")));
    }

    #[test]
    fn content_reads_refuse_cloud_only_files() {
        let fs = FakeFileSystem::new(&root(), 7);
        let path = Path::new(r"F:\cloud.txt");

        fs.add_file(path, b"remote").unwrap();
        fs.set_attributes(path, FileAttributes::RECALL_ON_DATA_ACCESS);

        let refused = fs.open(path).err().map(|failure| failure.kind());

        assert_eq!(refused, Some(OsErrorKind::CloudNotExpanded));
    }

    #[test]
    fn read_dir_lists_direct_children_only() {
        let fs = FakeFileSystem::new(&root(), 7);

        fs.add_file(Path::new(r"F:\d\x"), b"1").unwrap();
        fs.add_file(Path::new(r"F:\d\e\y"), b"2").unwrap();

        let listing = fs
            .read_dir(Path::new(r"F:\d"), &CancelToken::new())
            .unwrap();
        let names: Vec<OsString> = listing
            .entries
            .into_iter()
            .map(|entry| entry.name)
            .collect();

        assert_eq!(names, vec![OsString::from("e"), OsString::from("x")]);
    }
}
