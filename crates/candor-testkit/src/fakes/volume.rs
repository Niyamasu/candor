//! [`FakeVolume`]: an in-memory [`VolumeSource`] built from explicit entries.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use candor_os::{
    CancelToken, DirListing, EntryIssue, EntryMetadata, FileAttributes, FileTime, OsError,
    OsErrorKind, OsOperation, OsTarget, Timestamps, VolumeInfo, VolumeSource,
};

/// A directory tree held in memory.
///
/// Paths are absolute and compared by component. Adding an entry creates missing parent
/// folders. Failures can be injected per folder (the whole listing fails) or per entry (the
/// listing succeeds and reports an [`EntryIssue`]).
#[derive(Debug, Default)]
pub struct FakeVolume {
    volumes: Vec<VolumeInfo>,
    entries: HashMap<PathBuf, EntryMetadata>,
    children: HashMap<PathBuf, Vec<PathBuf>>,
    folder_failures: HashMap<PathBuf, OsErrorKind>,
    entry_failures: HashMap<PathBuf, Vec<(OsString, OsErrorKind)>>,
    listings: AtomicU64,
} // End of struct FakeVolume.

/// Builds the metadata of a plain file.
#[must_use]
pub fn file_entry(name: &str, size: u64) -> EntryMetadata {
    EntryMetadata {
        name: OsString::from(name),
        file_key: None,
        logical_size: size,
        allocated_size: Some(size),
        attributes: FileAttributes(FileAttributes::ARCHIVE),
        reparse_tag: None,
        times: Timestamps {
            created: Some(FileTime(1)),
            last_write: Some(FileTime(1)),
            last_access: Some(FileTime(1)),
        },
        link_count: Some(1),
    }
} // End of fn file_entry.

/// Builds the metadata of a folder.
#[must_use]
pub fn dir_entry(name: &str) -> EntryMetadata {
    EntryMetadata {
        attributes: FileAttributes(FileAttributes::DIRECTORY),
        allocated_size: Some(0),
        link_count: Some(1),
        ..file_entry(name, 0)
    }
} // End of fn dir_entry.

impl FakeVolume {
    /// Creates a fake whose only folder is `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root: PathBuf = root.into();
        let name: String = root.to_string_lossy().into_owned();
        let mut volume = Self::default();

        volume.entries.insert(root.clone(), dir_entry(&name));
        volume.children.insert(root, Vec::new());
        volume
    } // End of fn new.

    /// Adds a volume to the list [`VolumeSource::volumes`] returns.
    pub fn add_volume(&mut self, info: VolumeInfo) -> &mut Self {
        self.volumes.push(info);
        self
    } // End of fn add_volume.

    /// Adds a folder at `path` (and any missing parents).
    pub fn add_dir(&mut self, path: impl AsRef<Path>) -> &mut Self {
        let path: &Path = path.as_ref();
        let name: String = entry_name(path);

        self.add_entry(path, dir_entry(&name))
    } // End of fn add_dir.

    /// Adds a plain file of `size` bytes at `path` (and any missing parents).
    pub fn add_file(&mut self, path: impl AsRef<Path>, size: u64) -> &mut Self {
        let path: &Path = path.as_ref();
        let name: String = entry_name(path);

        self.add_entry(path, file_entry(&name, size))
    } // End of fn add_file.

    /// Adds `metadata` at `path`; the metadata's name is replaced by the path's last segment.
    pub fn add_entry(&mut self, path: impl AsRef<Path>, metadata: EntryMetadata) -> &mut Self {
        let path: PathBuf = path.as_ref().to_path_buf();
        let segment: OsString = path
            .file_name()
            .map_or_else(|| path.clone().into_os_string(), ToOwned::to_owned);
        let is_directory = metadata.attributes.is_directory();
        let entry = EntryMetadata {
            name: segment,
            ..metadata
        };

        self.ensure_parents(&path);
        self.link_to_parent(&path);
        self.entries.insert(path.clone(), entry);

        if is_directory {
            self.children.entry(path).or_default();
        } // End of if is_directory.

        self
    } // End of fn add_entry.

    /// Makes listing `folder` fail with `kind`.
    pub fn fail_folder(&mut self, folder: impl AsRef<Path>, kind: OsErrorKind) -> &mut Self {
        self.folder_failures
            .insert(folder.as_ref().to_path_buf(), kind);
        self
    } // End of fn fail_folder.

    /// Adds an entry named `name` in `folder` whose metadata cannot be read.
    pub fn fail_entry(
        &mut self,
        folder: impl AsRef<Path>,
        name: &str,
        kind: OsErrorKind,
    ) -> &mut Self {
        self.entry_failures
            .entry(folder.as_ref().to_path_buf())
            .or_default()
            .push((OsString::from(name), kind));
        self
    } // End of fn fail_entry.

    /// How many times [`VolumeSource::read_dir`] was called.
    #[must_use]
    pub fn listings(&self) -> u64 {
        self.listings.load(Ordering::Relaxed)
    } // End of fn listings.

    /// Creates missing parent folders of `path`.
    fn ensure_parents(&mut self, path: &Path) {
        let Some(parent) = path.parent() else {
            return;
        }; // End of let-else parent.
        let is_known = self.entries.contains_key(parent);

        if !is_known {
            self.add_dir(parent);
        } // End of if not is_known.
    } // End of fn ensure_parents.

    /// Lists `path` under its parent once.
    fn link_to_parent(&mut self, path: &Path) {
        let Some(parent) = path.parent() else {
            return;
        }; // End of let-else parent.
        let siblings: &mut Vec<PathBuf> = self.children.entry(parent.to_path_buf()).or_default();
        let is_listed = siblings.iter().any(|sibling| sibling == path);

        if !is_listed {
            siblings.push(path.to_path_buf());
        } // End of if not is_listed.
    } // End of fn link_to_parent.

    /// Builds the issues injected for entries of `folder`.
    fn entry_issues(&self, folder: &Path) -> Vec<EntryIssue> {
        let Some(failures) = self.entry_failures.get(folder) else {
            return Vec::new();
        }; // End of let-else failures.

        failures
            .iter()
            .map(|(name, kind)| EntryIssue {
                name: Some(name.clone()),
                error: OsError::new(
                    OsOperation::ReadMetadata,
                    OsTarget::Path(folder.join(name)),
                    *kind,
                ),
            })
            .collect()
    } // End of fn entry_issues.
} // End of impl FakeVolume.

/// The last segment of `path` as text (the whole path for a root).
fn entry_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.to_string_lossy(), |name| name.to_string_lossy())
        .into_owned()
} // End of fn entry_name.

impl VolumeSource for FakeVolume {
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError> {
        Ok(self.volumes.clone())
    } // End of fn volumes.

    fn metadata(&self, path: &Path) -> Result<EntryMetadata, OsError> {
        let target = OsTarget::Path(path.to_path_buf());

        self.entries
            .get(path)
            .cloned()
            .ok_or_else(|| OsError::new(OsOperation::ReadMetadata, target, OsErrorKind::NotFound))
    } // End of fn metadata.

    fn read_dir(&self, directory: &Path, cancel: &CancelToken) -> Result<DirListing, OsError> {
        let target = OsTarget::Path(directory.to_path_buf());

        self.listings.fetch_add(1, Ordering::Relaxed);

        if cancel.is_cancelled() {
            return Err(OsError::cancelled(OsOperation::ReadDirectory, target));
        } // End of if is_cancelled.

        if let Some(kind) = self.folder_failures.get(directory) {
            return Err(OsError::new(OsOperation::ReadDirectory, target, *kind));
        } // End of if let kind.

        let Some(child_paths) = self.children.get(directory) else {
            return Err(OsError::new(
                OsOperation::ReadDirectory,
                target,
                OsErrorKind::NotFound,
            ));
        }; // End of let-else child_paths.

        let entries: Vec<EntryMetadata> = child_paths
            .iter()
            .filter_map(|child| self.entries.get(child).cloned())
            .collect();
        let issues: Vec<EntryIssue> = self.entry_issues(directory);

        Ok(DirListing { entries, issues })
    } // End of fn read_dir.
} // End of impl VolumeSource for FakeVolume.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_returns_children_and_injected_issues() {
        let mut volume = FakeVolume::new("R:\\");
        volume
            .add_file("R:\\a\\b.txt", 10)
            .add_dir("R:\\a\\c")
            .fail_entry("R:\\a", "locked.bin", OsErrorKind::SharingViolation);

        let listing = volume
            .read_dir(Path::new("R:\\a"), &CancelToken::new())
            .unwrap();
        let mut names: Vec<OsString> = listing
            .entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect();
        names.sort();

        assert_eq!(names, vec![OsString::from("b.txt"), OsString::from("c")]);
        assert_eq!(listing.issues.len(), 1);
        assert_eq!(volume.listings(), 1);
    } // End of fn listing_returns_children_and_injected_issues.

    #[test]
    fn parents_are_created_and_listed() {
        let mut volume = FakeVolume::new("R:\\");
        volume.add_file("R:\\x\\y\\z.bin", 1);

        let root = volume
            .read_dir(Path::new("R:\\"), &CancelToken::new())
            .unwrap();
        let x_meta = volume.metadata(Path::new("R:\\x")).unwrap();

        assert_eq!(root.entries.len(), 1);
        assert!(x_meta.attributes.is_directory());
    } // End of fn parents_are_created_and_listed.

    #[test]
    fn failures_and_cancellation_are_errors() {
        let mut volume = FakeVolume::new("R:\\");
        volume
            .add_dir("R:\\denied")
            .fail_folder("R:\\denied", OsErrorKind::AccessDenied);
        let cancelled = CancelToken::new();
        cancelled.cancel();

        let denied = volume
            .read_dir(Path::new("R:\\denied"), &CancelToken::new())
            .unwrap_err();
        let stopped = volume.read_dir(Path::new("R:\\"), &cancelled).unwrap_err();
        let missing = volume.metadata(Path::new("R:\\nothing")).unwrap_err();

        assert_eq!(denied.kind(), OsErrorKind::AccessDenied);
        assert!(stopped.is_cancelled());
        assert_eq!(missing.kind(), OsErrorKind::NotFound);
    } // End of fn failures_and_cancellation_are_errors.
} // End of mod tests.
