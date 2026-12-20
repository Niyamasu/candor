//! Builds known folder trees inside a [`Sandbox`]: folders, files of given sizes or content,
//! and file times. Every path is checked by the sandbox before anything is written.

use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::sandbox::{Sandbox, SandboxError, io_error};

/// Bytes written per call when filling a file.
const CHUNK_SIZE: usize = 64 * 1024;

/// The period of the default content pattern (a prime, so blocks at different offsets differ).
const PATTERN_PERIOD: u64 = 251;

/// Times to set on a created file; `None` leaves a time as the OS set it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntryTimes {
    /// Last-write time.
    pub modified: Option<SystemTime>,
    /// Last-access time.
    pub accessed: Option<SystemTime>,
    /// Creation time (Windows only; ignored elsewhere).
    pub created: Option<SystemTime>,
} // End of struct EntryTimes.

/// Creates folders and files under one sandbox.
#[derive(Debug, Clone, Copy)]
pub struct TreeBuilder<'a> {
    sandbox: &'a Sandbox,
} // End of struct TreeBuilder.

impl Sandbox {
    /// A builder for trees inside this sandbox.
    #[must_use]
    pub fn tree(&self) -> TreeBuilder<'_> {
        TreeBuilder { sandbox: self }
    } // End of fn tree.
} // End of impl Sandbox.

impl TreeBuilder<'_> {
    /// Creates a folder (and its parents) at `relative` inside the sandbox.
    ///
    /// # Errors
    ///
    /// [`SandboxError::PathRefused`] when the path leaves the sandbox, or [`SandboxError::Io`].
    pub fn dir(&self, relative: impl AsRef<Path>) -> Result<PathBuf, SandboxError> {
        let path: PathBuf = self.sandbox.check(relative.as_ref())?;

        fs::create_dir_all(&path).map_err(|source| io_error("create folder", &path, source))?;
        Ok(path)
    } // End of fn dir.

    /// Creates a file of `size` bytes with a deterministic, non-repeating-per-block pattern.
    ///
    /// # Errors
    ///
    /// As [`TreeBuilder::dir`].
    pub fn file(&self, relative: impl AsRef<Path>, size: u64) -> Result<PathBuf, SandboxError> {
        self.write_generated(relative.as_ref(), size, pattern_byte)
    } // End of fn file.

    /// Creates a file of `size` bytes, every byte equal to `fill` (for duplicate tests).
    ///
    /// # Errors
    ///
    /// As [`TreeBuilder::dir`].
    pub fn file_filled(
        &self,
        relative: impl AsRef<Path>,
        size: u64,
        fill: u8,
    ) -> Result<PathBuf, SandboxError> {
        self.write_generated(relative.as_ref(), size, |_offset| fill)
    } // End of fn file_filled.

    /// Creates a file holding exactly `content`.
    ///
    /// # Errors
    ///
    /// As [`TreeBuilder::dir`].
    pub fn file_with(
        &self,
        relative: impl AsRef<Path>,
        content: &[u8],
    ) -> Result<PathBuf, SandboxError> {
        let path: PathBuf = self.prepare_file_path(relative.as_ref())?;

        fs::write(&path, content).map_err(|source| io_error("write file", &path, source))?;
        Ok(path)
    } // End of fn file_with.

    /// Sets the times of an existing file or folder inside the sandbox.
    ///
    /// # Errors
    ///
    /// As [`TreeBuilder::dir`].
    pub fn set_times(
        &self,
        relative: impl AsRef<Path>,
        times: EntryTimes,
    ) -> Result<(), SandboxError> {
        let path: PathBuf = self.sandbox.check(relative.as_ref())?;
        let file: File = open_for_times(&path)?;
        let file_times: FileTimes = to_file_times(times);

        file.set_times(file_times)
            .map_err(|source| io_error("set file times", &path, source))
    } // End of fn set_times.

    /// Checks the path and creates its parent folder.
    fn prepare_file_path(&self, relative: &Path) -> Result<PathBuf, SandboxError> {
        let path: PathBuf = self.sandbox.check(relative)?;

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|source| io_error("create folder", parent, source))?;
        } // End of if let parent.

        Ok(path)
    } // End of fn prepare_file_path.

    /// Writes `size` bytes produced by `byte_at(offset)`.
    fn write_generated(
        &self,
        relative: &Path,
        size: u64,
        byte_at: impl Fn(u64) -> u8,
    ) -> Result<PathBuf, SandboxError> {
        let path: PathBuf = self.prepare_file_path(relative)?;
        let mut file: File =
            File::create(&path).map_err(|source| io_error("create file", &path, source))?;
        let mut chunk: Vec<u8> = Vec::with_capacity(CHUNK_SIZE);
        let mut offset: u64 = 0;

        while offset < size {
            fill_chunk(&mut chunk, offset, size, &byte_at);
            file.write_all(&chunk)
                .map_err(|source| io_error("write file", &path, source))?;
            offset += chunk.len() as u64;
        } // End of while offset below size.

        file.sync_all()
            .map_err(|source| io_error("flush file", &path, source))?;
        Ok(path)
    } // End of fn write_generated.
} // End of impl TreeBuilder.

/// The default content byte at `offset`.
fn pattern_byte(offset: u64) -> u8 {
    // offset % 251 < 251, so it always fits in a byte.
    u8::try_from(offset % PATTERN_PERIOD).unwrap_or(0)
} // End of fn pattern_byte.

/// Refills `chunk` with the bytes from `offset` up to the chunk size or `size`.
fn fill_chunk(chunk: &mut Vec<u8>, offset: u64, size: u64, byte_at: &impl Fn(u64) -> u8) {
    let remaining: u64 = size - offset;
    let length: u64 = remaining.min(CHUNK_SIZE as u64);

    chunk.clear();
    chunk.extend((offset..offset + length).map(byte_at));
} // End of fn fill_chunk.

/// Opens a file or folder with the access `File::set_times` needs.
fn open_for_times(path: &Path) -> Result<File, SandboxError> {
    let mut options = fs::OpenOptions::new();

    options.write(true);
    add_folder_flag(&mut options);
    options
        .open(path)
        .map_err(|source| io_error("open for set times", path, source))
} // End of fn open_for_times.

/// Lets the open call accept folders on Windows (`FILE_FLAG_BACKUP_SEMANTICS`).
#[cfg(windows)]
fn add_folder_flag(options: &mut fs::OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;

    /// `FILE_FLAG_BACKUP_SEMANTICS`.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
} // End of fn add_folder_flag.

/// Folders cannot be opened for writing elsewhere; files work unchanged.
#[cfg(not(windows))]
fn add_folder_flag(_options: &mut fs::OpenOptions) {}

/// Converts the requested times to `FileTimes`.
fn to_file_times(times: EntryTimes) -> FileTimes {
    let mut file_times = FileTimes::new();

    if let Some(modified) = times.modified {
        file_times = file_times.set_modified(modified);
    } // End of if let modified.

    if let Some(accessed) = times.accessed {
        file_times = file_times.set_accessed(accessed);
    } // End of if let accessed.

    with_created(file_times, times.created)
} // End of fn to_file_times.

/// Adds the creation time on Windows.
#[cfg(windows)]
fn with_created(file_times: FileTimes, created: Option<SystemTime>) -> FileTimes {
    use std::os::windows::fs::FileTimesExt;

    match created {
        Some(time) => file_times.set_created(time),
        None => file_times,
    } // End of match created.
} // End of fn with_created.

/// Creation times are not settable elsewhere.
#[cfg(not(windows))]
fn with_created(file_times: FileTimes, _created: Option<SystemTime>) -> FileTimes {
    file_times
} // End of fn with_created.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_differs_between_neighbouring_blocks() {
        let first: Vec<u8> = (0..4096).map(pattern_byte).collect();
        let second: Vec<u8> = (4096..8192).map(pattern_byte).collect();

        assert_ne!(first, second);
    } // End of fn pattern_differs_between_neighbouring_blocks.

    #[test]
    fn chunks_stop_at_the_requested_size() {
        let mut chunk: Vec<u8> = Vec::new();

        fill_chunk(&mut chunk, 10, 15, &pattern_byte);

        assert_eq!(chunk, vec![10, 11, 12, 13, 14]);
    } // End of fn chunks_stop_at_the_requested_size.
} // End of mod tests.
