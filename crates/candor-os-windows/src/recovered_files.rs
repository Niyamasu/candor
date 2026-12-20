//! `RecoveredFileWriter`: `CREATE_NEW` files at the confirmed destination, flushed and synced.
//!
//! A file is only ever created new: when anything (a file, a folder or a link, even a
//! dangling one) already has the name, creation fails and nothing is replaced. The caller (the
//! core restore) has already refused a destination on the source volume or disk.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use candor_os::{
    OsError, OsErrorKind, OsOperation, OsTarget, RecoveredFileSink, RecoveredFileWriter,
};

/// Writes recovered files with the standard library's `CREATE_NEW` open.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRecoveredFiles;

impl WindowsRecoveredFiles {
    /// A writer.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsRecoveredFiles.

impl RecoveredFileWriter for WindowsRecoveredFiles {
    fn ensure_directory(&self, path: &Path) -> Result<(), OsError> {
        std::fs::create_dir_all(path)
            .map_err(|error| io_error(OsOperation::CreateDirectory, path, error))
    } // End of fn ensure_directory.

    fn exists(&self, path: &Path) -> Result<bool, OsError> {
        let probed: std::io::Result<std::fs::Metadata> = std::fs::symlink_metadata(path);

        match probed {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io_error(OsOperation::ProbePath, path, error)),
        } // End of match probed.
    } // End of fn exists.

    fn create_new(&self, path: &Path) -> Result<Box<dyn RecoveredFileSink>, OsError> {
        let file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| io_error(OsOperation::WriteRecoveredFile, path, error))?;

        Ok(Box::new(RecoveredFile {
            file,
            path: path.to_path_buf(),
        }))
    } // End of fn create_new.
} // End of impl RecoveredFileWriter for WindowsRecoveredFiles.

/// One recovered file being written.
#[derive(Debug)]
struct RecoveredFile {
    /// The new file.
    file: File,
    /// Its path, for errors.
    path: PathBuf,
} // End of struct RecoveredFile.

impl RecoveredFileSink for RecoveredFile {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), OsError> {
        self.file
            .write_all(bytes)
            .map_err(|error| io_error(OsOperation::WriteRecoveredFile, &self.path, error))
    } // End of fn write_all.

    fn finish(mut self: Box<Self>) -> Result<(), OsError> {
        self.file
            .flush()
            .map_err(|error| io_error(OsOperation::WriteRecoveredFile, &self.path, error))?;
        // `sync_all` is `FlushFileBuffers`: the bytes reach the disk before success is reported.
        self.file
            .sync_all()
            .map_err(|error| io_error(OsOperation::WriteRecoveredFile, &self.path, error))
    } // End of fn finish.
} // End of impl RecoveredFileSink for RecoveredFile.

/// An [`OsError`] for `operation` on `path` from an I/O failure (the Win32 code is kept, so an
/// existing name reads `ERROR_FILE_EXISTS`, code 80).
fn io_error(operation: OsOperation, path: &Path, error: std::io::Error) -> OsError {
    let kind: OsErrorKind = error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .map_or(OsErrorKind::Other, crate::error::kind_from_win32);

    OsError::new(operation, OsTarget::Path(path.to_path_buf()), kind).with_source(error)
} // End of fn io_error.
