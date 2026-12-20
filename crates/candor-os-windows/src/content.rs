//! `WindowsContentReader`: range reads of local, non-placeholder files for hashing, opened
//! read-only with no-recall and sequential-scan hints; placeholders are refused.
//!
//! Before any open the path's attributes are checked: a recall or offline attribute is
//! refused with `CloudNotExpanded`, a folder with `Unsupported`, and a junction or symlink
//! with `ReparseNotFollowed` (the tag is read through an attribute-only handle on the link
//! itself). The content handle asks for `FILE_WRITE_ATTRIBUTES` only to call `SetFileTime`
//! with `0xFFFFFFFF`, so hashing never updates the last-access time; when that right is denied
//! the open is refused (`AccessDenied`) rather than changing the time silently. The handle also
//! gets a low I/O priority hint.

use std::path::{Path, PathBuf};

use candor_os::{
    ContentHandle, ContentReader, FileAttributes, OsError, OsErrorKind, OsOperation, ReparseTag,
};
use windows::Win32::Foundation::ERROR_HANDLE_EOF;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_IO_PRIORITY_HINT_INFO, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_STANDARD_INFO, FileIoPriorityHintInfo, IoPriorityHintLow, ReadFile,
    SYNCHRONIZE, SetFileInformationByHandle,
};
use windows::Win32::System::IO::{OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};

use crate::error::{from_windows, win32_from_hresult};
use crate::handle::OwnedHandle;
use crate::walker::{
    GuardedHandle, METADATA_FLAGS, attributes_of, open_handle, open_preserving_access_time,
    path_target, query_info, reparse_tag_of,
};

/// Flags for content opens: links are not opened with `OPEN_REPARSE_POINT` here (that would
/// bypass the WOF filter and read an empty stream); links were refused before the open.
const CONTENT_FLAGS: FILE_FLAGS_AND_ATTRIBUTES =
    FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_OPEN_NO_RECALL.0 | FILE_FLAG_SEQUENTIAL_SCAN.0);

/// The Windows content reader for hashing local files.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsContentReader;

impl WindowsContentReader {
    /// A content reader.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsContentReader.

impl ContentReader for WindowsContentReader {
    fn open(&self, path: &Path) -> Result<Box<dyn ContentHandle>, OsError> {
        let attributes = FileAttributes(attributes_of(path, OsOperation::OpenContent)?);
        let refusal: Option<OsErrorKind> = refusal_for(attributes);
        let is_cloud = refusal == Some(OsErrorKind::CloudNotExpanded);

        if is_cloud {
            // Checked before any handle is opened on the path (rule 7).
            return Err(refusal_error(path, OsErrorKind::CloudNotExpanded));
        } // End of if is_cloud.

        refuse_links(path, attributes)?;

        if let Some(kind) = refusal {
            return Err(refusal_error(path, kind));
        } // End of if let refusal.

        let expected: FileIdentity = identity_at_path(path)?;
        let handle: OwnedHandle = open_content(path)?;

        refuse_after_open(path, &handle)?;
        refuse_swapped(path, &handle, expected)?;

        let size: u64 = content_size(path, &handle)?;

        lower_io_priority(&handle);

        Ok(Box::new(WindowsContentHandle {
            handle,
            size,
            path: path.to_path_buf(),
        }))
    } // End of fn open.
} // End of impl ContentReader for WindowsContentReader.

/// An open file being read by ranges.
#[derive(Debug)]
pub struct WindowsContentHandle {
    /// The read handle (last-access frozen).
    handle: OwnedHandle,
    /// Logical size at open time.
    size: u64,
    /// The path, for error context.
    path: PathBuf,
} // End of struct WindowsContentHandle.

impl ContentHandle for WindowsContentHandle {
    fn size(&self) -> u64 {
        self.size
    } // End of fn size.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, OsError> {
        let chunk_len: usize = buffer.len().min(u32::MAX as usize);
        let chunk: &mut [u8] = buffer.get_mut(..chunk_len).unwrap_or_default();
        let is_empty = chunk.is_empty();

        if is_empty {
            return Ok(0);
        } // End of if is_empty.

        let mut overlapped: OVERLAPPED = positioned_at(offset);
        let mut read: u32 = 0;
        // SAFETY: the handle is a synchronous file handle, so the read completes before
        // `ReadFile` returns; `chunk`, `read` and `overlapped` are valid and outlive the call;
        // the wrapper passes the chunk length (at most u32::MAX) as the size.
        let result = unsafe {
            ReadFile(
                self.handle.raw(),
                Some(chunk),
                Some(&raw mut read),
                Some(&raw mut overlapped),
            )
        };

        match result {
            Ok(()) => Ok(usize::try_from(read).unwrap_or(chunk_len)),
            Err(error) if is_end_of_file(&error) => Ok(0),
            Err(error) => Err(from_windows(
                OsOperation::ReadContent,
                path_target(&self.path),
                &error,
            )),
        } // End of match result.
    } // End of fn read_at.
} // End of impl ContentHandle for WindowsContentHandle.

/// The reason the reader refuses an entry with these attributes, if any.
///
/// Cloud attributes are checked first, so a placeholder is never opened (rule 7).
#[must_use]
pub fn refusal_for(attributes: FileAttributes) -> Option<OsErrorKind> {
    let is_cloud = attributes.is_cloud_only();
    let is_directory = attributes.is_directory();

    if is_cloud {
        Some(OsErrorKind::CloudNotExpanded)
    } else if is_directory {
        Some(OsErrorKind::Unsupported)
    } else {
        None
    } // End of if is_cloud.
} // End of fn refusal_for.

/// The error for a refused open.
fn refusal_error(path: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::OpenContent, path_target(path), kind)
} // End of fn refusal_error.

/// Refuses junctions, symlinks and cloud-tagged files, reading the tag on the link itself.
fn refuse_links(path: &Path, attributes: FileAttributes) -> Result<(), OsError> {
    let is_reparse = attributes.is_reparse_point();

    if !is_reparse {
        return Ok(());
    } // End of if not a reparse point.

    let tag: ReparseTag = reparse_tag_of(path, OsOperation::OpenContent)?;

    match tag_refusal(tag) {
        Some(kind) => Err(refusal_error(path, kind)),
        None => Ok(()),
    } // End of match tag_refusal.
} // End of fn refuse_links.

/// The refusal a reparse tag causes: links are never followed, cloud files never read.
#[must_use]
pub fn tag_refusal(tag: ReparseTag) -> Option<OsErrorKind> {
    let is_cloud = tag.is_cloud();
    let is_link = tag.is_name_surrogate();

    if is_cloud {
        Some(OsErrorKind::CloudNotExpanded)
    } else if is_link {
        Some(OsErrorKind::ReparseNotFollowed)
    } else {
        None
    } // End of if is_cloud.
} // End of fn tag_refusal.

/// Opens for reading with the last-access time frozen; refuses when it cannot be frozen.
fn open_content(path: &Path) -> Result<OwnedHandle, OsError> {
    let access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let opened: GuardedHandle = open_preserving_access_time(path, access, CONTENT_FLAGS)
        .map_err(|error| from_windows(OsOperation::OpenContent, path_target(path), &error))?;
    let is_unprotected = !opened.access_time_frozen;

    if is_unprotected {
        // The read would update the last-access time, which rule 1 forbids.
        let error = OsError::new(
            OsOperation::OpenContent,
            path_target(path),
            OsErrorKind::AccessDenied,
        );

        return Err(error);
    } // End of if is_unprotected.

    Ok(opened.handle)
} // End of fn open_content.

/// Re-checks the opened file (it may have changed since the attribute check).
fn refuse_after_open(path: &Path, handle: &OwnedHandle) -> Result<(), OsError> {
    let info: FILE_ATTRIBUTE_TAG_INFO = query_info(handle)
        .map_err(|error| from_windows(OsOperation::OpenContent, path_target(path), &error))?;
    let attributes = FileAttributes(info.FileAttributes);
    let tag_kind: Option<OsErrorKind> = attributes
        .is_reparse_point()
        .then(|| tag_refusal(ReparseTag(info.ReparseTag)))
        .flatten();
    let refusal: Option<OsErrorKind> = refusal_for(attributes).or(tag_kind);

    match refusal {
        Some(kind) => Err(refusal_error(path, kind)),
        None => Ok(()),
    } // End of match refusal.
} // End of fn refuse_after_open.

/// A file's identity: the volume serial and the 128-bit file id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    /// The volume serial number.
    volume: u64,
    /// The file id.
    file: [u8; 16],
} // End of struct FileIdentity.

impl From<FILE_ID_INFO> for FileIdentity {
    fn from(info: FILE_ID_INFO) -> Self {
        Self {
            volume: info.VolumeSerialNumber,
            file: info.FileId.Identifier,
        }
    } // End of fn from.
} // End of impl From<FILE_ID_INFO> for FileIdentity.

/// The identity of the entry at `path` itself, read through an attribute-only handle that
/// opens a link rather than its target (and never recalls content). It refuses a path that
/// became a link after the first check.
fn identity_at_path(path: &Path) -> Result<FileIdentity, OsError> {
    let to_error = |error: windows::core::Error| {
        from_windows(OsOperation::OpenContent, path_target(path), &error)
    };
    let handle: OwnedHandle =
        open_handle(path, FILE_READ_ATTRIBUTES, METADATA_FLAGS).map_err(to_error)?;

    refuse_after_open(path, &handle)?;

    let info: FILE_ID_INFO = query_info(&handle).map_err(to_error)?;

    Ok(FileIdentity::from(info))
} // End of fn identity_at_path.

/// Refuses a content handle that opened another file than the one checked by path: a link
/// swapped in between the check and the open was followed, which the safety rules forbid.
fn refuse_swapped(
    path: &Path,
    handle: &OwnedHandle,
    expected: FileIdentity,
) -> Result<(), OsError> {
    let info: FILE_ID_INFO = query_info(handle)
        .map_err(|error| from_windows(OsOperation::OpenContent, path_target(path), &error))?;
    let is_swapped = FileIdentity::from(info) != expected;

    if is_swapped {
        return Err(refusal_error(path, OsErrorKind::ReparseNotFollowed));
    } // End of if is_swapped.

    Ok(())
} // End of fn refuse_swapped.

/// The logical size of the opened file.
fn content_size(path: &Path, handle: &OwnedHandle) -> Result<u64, OsError> {
    let info: FILE_STANDARD_INFO = query_info(handle)
        .map_err(|error| from_windows(OsOperation::OpenContent, path_target(path), &error))?;

    Ok(u64::try_from(info.EndOfFile).unwrap_or(0))
} // End of fn content_size.

/// Asks for a low I/O priority on this handle (a hint drivers may ignore).
fn lower_io_priority(handle: &OwnedHandle) {
    let hint = FILE_IO_PRIORITY_HINT_INFO {
        PriorityHint: IoPriorityHintLow,
    };
    // A size that does not fit makes the call fail, which only skips the hint.
    let size: u32 = u32::try_from(size_of::<FILE_IO_PRIORITY_HINT_INFO>()).unwrap_or(0);
    // SAFETY: `hint` is a FILE_IO_PRIORITY_HINT_INFO of `size` bytes that outlives the call,
    // matching the FileIoPriorityHintInfo class; it changes the handle's I/O priority only,
    // never the file.
    let applied = unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileIoPriorityHintInfo,
            (&raw const hint).cast(),
            size,
        )
    };

    // A refused hint only means normal I/O priority; the read itself is unaffected.
    drop(applied);
} // End of fn lower_io_priority.

/// An OVERLAPPED that positions a synchronous read at `offset`.
fn positioned_at(offset: u64) -> OVERLAPPED {
    let low: u32 = u32::try_from(offset & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    let high: u32 = u32::try_from(offset >> 32).unwrap_or(u32::MAX);

    OVERLAPPED {
        Anonymous: OVERLAPPED_0 {
            Anonymous: OVERLAPPED_0_0 {
                Offset: low,
                OffsetHigh: high,
            },
        },
        ..OVERLAPPED::default()
    }
} // End of fn positioned_at.

/// True for the error a positioned read past the end returns.
fn is_end_of_file(error: &windows::core::Error) -> bool {
    win32_from_hresult(error.code().0) == Some(ERROR_HANDLE_EOF.0)
} // End of fn is_end_of_file.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_attributes_are_refused_before_folders() {
        let cloud_folder =
            FileAttributes(FileAttributes::DIRECTORY | FileAttributes::RECALL_ON_OPEN);
        let offline = FileAttributes(FileAttributes::OFFLINE);
        let folder = FileAttributes(FileAttributes::DIRECTORY);
        let plain = FileAttributes(FileAttributes::ARCHIVE);

        assert_eq!(
            refusal_for(cloud_folder),
            Some(OsErrorKind::CloudNotExpanded)
        );
        assert_eq!(refusal_for(offline), Some(OsErrorKind::CloudNotExpanded));
        assert_eq!(refusal_for(folder), Some(OsErrorKind::Unsupported));
        assert_eq!(refusal_for(plain), None);
    } // End of fn cloud_attributes_are_refused_before_folders.

    #[test]
    fn link_and_cloud_tags_are_refused_but_wof_is_read() {
        assert_eq!(
            tag_refusal(ReparseTag(ReparseTag::SYMLINK)),
            Some(OsErrorKind::ReparseNotFollowed)
        );
        assert_eq!(
            tag_refusal(ReparseTag(ReparseTag::MOUNT_POINT)),
            Some(OsErrorKind::ReparseNotFollowed)
        );
        assert_eq!(
            tag_refusal(ReparseTag(ReparseTag::CLOUD)),
            Some(OsErrorKind::CloudNotExpanded)
        );
        assert_eq!(tag_refusal(ReparseTag(ReparseTag::WOF)), None);
    } // End of fn link_and_cloud_tags_are_refused_but_wof_is_read.

    #[test]
    fn offsets_split_into_low_and_high_words() {
        let overlapped = positioned_at(0x1_0000_0002);
        // SAFETY: test-only read of the union variant `positioned_at` wrote.
        let words = unsafe { overlapped.Anonymous.Anonymous };

        assert_eq!(words.Offset, 2);
        assert_eq!(words.OffsetHigh, 1);
    } // End of fn offsets_split_into_low_and_high_words.
} // End of mod tests.
