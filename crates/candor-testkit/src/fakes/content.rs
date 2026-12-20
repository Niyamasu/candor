//! [`FakeContent`]: an in-memory [`ContentReader`] that refuses cloud-only files and records
//! every open, so tests can prove a placeholder was never read.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use candor_os::{ContentHandle, ContentReader, OsError, OsErrorKind, OsOperation, OsTarget};

/// File contents held in memory, keyed by path.
#[derive(Debug, Default)]
pub struct FakeContent {
    files: HashMap<PathBuf, Arc<[u8]>>,
    cloud_only: HashSet<PathBuf>,
    opened: Mutex<Vec<PathBuf>>,
    refused_cloud: Mutex<Vec<PathBuf>>,
} // End of struct FakeContent.

impl FakeContent {
    /// Creates an empty fake.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Stores `content` for `path`.
    pub fn add(&mut self, path: impl Into<PathBuf>, content: impl Into<Vec<u8>>) -> &mut Self {
        let bytes: Vec<u8> = content.into();

        self.files.insert(path.into(), Arc::from(bytes));
        self
    } // End of fn add.

    /// Marks `path` as a cloud-only placeholder: opening it is refused and recorded.
    pub fn add_cloud_only(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.cloud_only.insert(path.into());
        self
    } // End of fn add_cloud_only.

    /// Every path opened successfully, in order.
    #[must_use]
    pub fn opened(&self) -> Vec<PathBuf> {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    } // End of fn opened.

    /// Every cloud-only path someone tried to open, in order (should stay empty).
    #[must_use]
    pub fn refused_cloud(&self) -> Vec<PathBuf> {
        self.refused_cloud
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    } // End of fn refused_cloud.
} // End of impl FakeContent.

impl ContentReader for FakeContent {
    fn open(&self, path: &Path) -> Result<Box<dyn ContentHandle>, OsError> {
        let target = OsTarget::Path(path.to_path_buf());
        let is_cloud_only = self.cloud_only.contains(path);

        if is_cloud_only {
            // A poisoned lock only means another test thread panicked; the list is still valid.
            self.refused_cloud
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.to_path_buf());
            return Err(OsError::new(
                OsOperation::OpenContent,
                target,
                OsErrorKind::CloudNotExpanded,
            ));
        } // End of if is_cloud_only.

        let Some(data) = self.files.get(path) else {
            return Err(OsError::new(
                OsOperation::OpenContent,
                target,
                OsErrorKind::NotFound,
            ));
        }; // End of let-else data.

        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path.to_path_buf());
        Ok(Box::new(FakeHandle {
            data: Arc::clone(data),
        }))
    } // End of fn open.
} // End of impl ContentReader for FakeContent.

/// An open fake file.
#[derive(Debug)]
struct FakeHandle {
    data: Arc<[u8]>,
} // End of struct FakeHandle.

impl ContentHandle for FakeHandle {
    fn size(&self) -> u64 {
        self.data.len() as u64
    } // End of fn size.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, OsError> {
        let start: usize = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.data.len());
        let available: &[u8] = self.data.get(start..).unwrap_or_default();
        let count: usize = available.len().min(buffer.len());
        let source: &[u8] = available.get(..count).unwrap_or_default();
        let destination: &mut [u8] = buffer.get_mut(..count).unwrap_or_default();

        destination.copy_from_slice(source);
        Ok(count)
    } // End of fn read_at.
} // End of impl ContentHandle for FakeHandle.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ranges_and_records_opens() {
        let mut content = FakeContent::new();
        content.add("R:\\a.bin", vec![1, 2, 3, 4, 5]);

        let mut handle = content.open(Path::new("R:\\a.bin")).unwrap();
        let mut buffer = [0_u8; 3];
        let middle = handle.read_at(3, &mut buffer).unwrap();
        let past_end = handle.read_at(9, &mut buffer).unwrap();

        assert_eq!(handle.size(), 5);
        assert_eq!(middle, 2);
        assert_eq!(buffer[..2], [4, 5]);
        assert_eq!(past_end, 0);
        assert_eq!(content.opened(), vec![PathBuf::from("R:\\a.bin")]);
    } // End of fn reads_ranges_and_records_opens.

    #[test]
    fn cloud_only_files_are_refused_and_recorded() {
        let mut content = FakeContent::new();
        content.add_cloud_only("R:\\cloud.docx");

        let error = content.open(Path::new("R:\\cloud.docx")).err().unwrap();

        assert_eq!(error.kind(), OsErrorKind::CloudNotExpanded);
        assert_eq!(content.refused_cloud().len(), 1);
        assert!(content.opened().is_empty());
    } // End of fn cloud_only_files_are_refused_and_recorded.
} // End of mod tests.
