//! `WindowsVolumeSource`: the read-only directory walker behind `VolumeSource`.
//!
//! One directory per call, with per-entry file key, logical and allocated size, attributes,
//! reparse tag, times and link count; long paths through the `\\?\` prefix; reparse points
//! are never followed and cloud placeholders are never opened.
//!
//! Enumeration uses `GetFileInformationByHandleEx` with `FileIdExtdDirectoryInfo` (128-bit
//! file ids and the reparse tag), falling back to `FileIdBothDirectoryInfo` (64-bit ids, tag
//! in `EaSize`) on file systems that refuse the extended class. Each folder handle asks for
//! `FILE_WRITE_ATTRIBUTES` only to call `SetFileTime` with `0xFFFFFFFF`, which stops the
//! listing from updating the folder's last-access time; nothing is ever written. When that
//! right is denied the folder is still listed read-only and counted in
//! [`WindowsVolumeSource::last_access_unsuppressed`].

use std::ffi::OsString;
use std::mem::offset_of;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use candor_os::{
    CancelToken, Capability, CapabilityQuery, CapabilityStatus, DirListing, EntryIssue,
    EntryMetadata, FileAttributes, FileId, FileKey, FileTime, Limitation, LimitationSeverity,
    Message, OsError, OsErrorKind, OsOperation, OsTarget, ReparseTag, Timestamps, VolumeInfo,
    VolumeSerial, VolumeSource,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
    ERROR_NOT_SUPPORTED, ERROR_WRITE_PROTECT, FILETIME, GetLastError,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_BOTH_DIR_INFO, FILE_ID_EXTD_DIR_INFO, FILE_ID_INFO,
    FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_WRITE_ATTRIBUTES,
    FileAttributeTagInfo, FileBasicInfo, FileIdBothDirectoryInfo, FileIdExtdDirectoryInfo,
    FileIdInfo, FileStandardInfo, GetCompressedFileSizeW, GetFileAttributesW,
    GetFileInformationByHandleEx, INVALID_FILE_ATTRIBUTES, INVALID_FILE_SIZE, OPEN_EXISTING,
    SYNCHRONIZE, SetFileTime,
};
use windows::core::PCWSTR;

use crate::error::{from_win32, from_windows, win32_from_hresult};
use crate::handle::OwnedHandle;
use crate::volumes::list_volumes;
use crate::wide::to_verbatim_wide;

/// Size of one directory-listing batch.
const LISTING_BUFFER_BYTES: usize = 64 * 1024;

/// Alignment the directory information classes require (a `LONGLONG` boundary).
const RECORD_ALIGNMENT: usize = 8;

/// The `SetFileTime` value that stops later operations on a handle from changing a time.
const KEEP_TIME_UNCHANGED: FILETIME = FILETIME {
    dwLowDateTime: u32::MAX,
    dwHighDateTime: u32::MAX,
};

/// Opens never lock other programs out.
const SHARE_ALL: FILE_SHARE_MODE =
    FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0);

/// Flags for attribute-only opens: folders allowed, links not followed, nothing recalled.
pub(crate) const METADATA_FLAGS: FILE_FLAGS_AND_ATTRIBUTES = FILE_FLAGS_AND_ATTRIBUTES(
    FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_OPEN_NO_RECALL.0,
);

/// `ERROR_INVALID_LEVEL`: the file system does not know the information class.
const ERROR_INVALID_LEVEL: u32 = 124;

/// Message id: a capability the storage source does not provide.
const NOT_STORAGE_WHAT: &str = "os-storage-capability-not-provided";

/// Message id: why the storage source does not provide it.
const NOT_STORAGE_WHY: &str = "os-storage-capability-not-provided-why";

/// How the walker fills [`EntryMetadata::link_count`] for files in a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum LinkCountMode {
    /// Leave link counts empty in listings: no per-file open. Hard links are still found by
    /// file key, which every listed entry carries.
    #[default]
    KeysOnly,
    /// Open each file for attributes only to read its link count (one extra open per file).
    OpenEachFile,
} // End of enum LinkCountMode.

/// The Windows directory walker: lists volumes and enumerates folders read-only.
#[derive(Debug, Default)]
pub struct WindowsVolumeSource {
    /// How link counts are filled.
    link_counts: LinkCountMode,
    /// Folders listed without last-access suppression.
    unsuppressed_folders: AtomicU64,
} // End of struct WindowsVolumeSource.

impl WindowsVolumeSource {
    /// A walker with the default (fast) settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Sets how link counts are filled in listings.
    #[must_use]
    pub fn with_link_counts(mut self, mode: LinkCountMode) -> Self {
        self.link_counts = mode;
        self
    } // End of fn with_link_counts.

    /// How many folders were listed without last-access suppression, because the user may
    /// not write their attributes (their last-access time may have been updated by the OS).
    #[must_use]
    pub fn last_access_unsuppressed(&self) -> u64 {
        self.unsuppressed_folders.load(Ordering::Relaxed)
    } // End of fn last_access_unsuppressed.

    /// Counts a folder whose last-access time could not be protected.
    fn note_unsuppressed(&self, opened: &GuardedHandle) {
        let is_unprotected = !opened.access_time_frozen;

        if is_unprotected {
            // Relaxed: a statistics counter with no ordering relation to other data.
            self.unsuppressed_folders.fetch_add(1, Ordering::Relaxed);
        } // End of if is_unprotected.
    } // End of fn note_unsuppressed.

    /// Reads the link count of one listed file, when the mode asks for it.
    fn link_count_of(&self, path: &Path, entry: &EntryMetadata) -> Option<Result<u32, OsError>> {
        let wants_count = self.link_counts == LinkCountMode::OpenEachFile;
        let is_countable = wants_count && !entry.attributes.is_directory();
        let is_openable = is_countable && !entry.attributes.is_cloud_only();

        is_openable.then(|| read_link_count(path))
    } // End of fn link_count_of.
} // End of impl WindowsVolumeSource.

impl VolumeSource for WindowsVolumeSource {
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError> {
        list_volumes()
    } // End of fn volumes.

    fn metadata(&self, path: &Path) -> Result<EntryMetadata, OsError> {
        let attributes: u32 = attributes_of(path, OsOperation::ReadMetadata)?;
        let is_cloud = FileAttributes(attributes).is_cloud_only();

        if is_cloud {
            return Ok(cloud_metadata(path, attributes));
        } // End of if is_cloud.

        read_metadata_by_handle(path)
    } // End of fn metadata.

    fn read_dir(&self, directory: &Path, cancel: &CancelToken) -> Result<DirListing, OsError> {
        check_cancel(cancel, directory)?;
        refuse_unlistable(directory)?;

        let opened: GuardedHandle = open_folder(directory)?;

        refuse_link_folder(&opened.handle, directory)?;
        self.note_unsuppressed(&opened);

        let serial: Option<VolumeSerial> = handle_serial(&opened.handle);
        let records: Vec<RawEntry> = enumerate(&opened.handle, directory, cancel)?;
        let mut listing: DirListing = self.build_listing(directory, serial, records);

        report_unsuppressed(&opened, directory, &mut listing);
        Ok(listing)
    } // End of fn read_dir.
} // End of impl VolumeSource for WindowsVolumeSource.

impl WindowsVolumeSource {
    /// Turns raw records into entries, reading extra sizes where A.3.4 needs them.
    fn build_listing(
        &self,
        directory: &Path,
        serial: Option<VolumeSerial>,
        records: Vec<RawEntry>,
    ) -> DirListing {
        let mut listing = DirListing {
            entries: Vec::with_capacity(records.len()),
            issues: Vec::new(),
        };

        for record in records {
            self.push_entry(directory, serial, record, &mut listing);
        } // End of for record.

        listing
    } // End of fn build_listing.

    /// Adds one entry; a detail that cannot be read is left `None` and reported as an issue.
    fn push_entry(
        &self,
        directory: &Path,
        serial: Option<VolumeSerial>,
        record: RawEntry,
        listing: &mut DirListing,
    ) {
        let mut entry: EntryMetadata = record.into_metadata(serial);
        let child = directory.join(&entry.name);
        let wants_true_size = needs_true_size(&entry);

        if wants_true_size {
            match compressed_size(&child) {
                Ok(size) => entry.allocated_size = Some(size),
                Err(error) => {
                    entry.allocated_size = None;
                    push_issue(listing, &entry.name, error);
                }
            } // End of match compressed_size.
        } // End of if wants_true_size.

        match self.link_count_of(&child, &entry) {
            Some(Ok(count)) => entry.link_count = Some(count),
            Some(Err(error)) => push_issue(listing, &entry.name, error),
            None => {}
        } // End of match link_count_of.

        listing.entries.push(entry);
    } // End of fn push_entry.
} // End of impl WindowsVolumeSource.

impl CapabilityQuery for WindowsVolumeSource {
    fn capability(&self, capability: Capability) -> CapabilityStatus {
        match capability {
            Capability::DirectoryEnumeration
            | Capability::FileKeys
            | Capability::AllocatedSizes
            | Capability::ContentRead
            | Capability::PathProbe
            | Capability::BackgroundPriority => CapabilityStatus::Available,
            // `Capability` is non-exhaustive: every other one belongs to another source.
            _ => not_a_storage_capability(capability),
        } // End of match capability.
    } // End of fn capability.
} // End of impl CapabilityQuery for WindowsVolumeSource.

/// The status for a resource capability asked of the storage source.
fn not_a_storage_capability(capability: Capability) -> CapabilityStatus {
    let name: String = format!("{capability:?}");
    let what = Message::new(NOT_STORAGE_WHAT).with_arg("capability", name);
    let why = Message::new(NOT_STORAGE_WHY);

    CapabilityStatus::Unavailable(Limitation::new(what, why, LimitationSeverity::Unavailable))
} // End of fn not_a_storage_capability.

// ---------------------------------------------------------------------------------------------
// Handles and per-handle queries, shared with the content reader and the volume list.
// ---------------------------------------------------------------------------------------------

/// Opens `path` (in `\\?\` form) with `access`, sharing everything, never creating it.
///
/// # Errors
///
/// The `windows` error from `CreateFileW`.
pub(crate) fn open_handle(
    path: &Path,
    access: FILE_ACCESS_RIGHTS,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
) -> windows::core::Result<OwnedHandle> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call; no security
    // attributes or template handle are passed; OPEN_EXISTING never creates or truncates.
    let opened = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access.0,
            SHARE_ALL,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }?;

    // SAFETY: `opened` was just returned by CreateFileW and nothing else holds or closes it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(opened) };

    owned.ok_or_else(|| windows::core::Error::from(ERROR_INVALID_HANDLE))
} // End of fn open_handle.

/// A handle plus whether last-access updates through it are suppressed.
#[derive(Debug)]
pub(crate) struct GuardedHandle {
    /// The open handle.
    pub(crate) handle: OwnedHandle,
    /// True when `SetFileTime(0xFFFFFFFF)` took effect on this handle.
    pub(crate) access_time_frozen: bool,
} // End of struct GuardedHandle.

/// Opens with `read_access` plus `FILE_WRITE_ATTRIBUTES` and freezes the last-access time;
/// when that right is denied (or the medium is read-only), reopens with `read_access` only.
///
/// `FILE_WRITE_ATTRIBUTES` is used for the `SetFileTime` call alone; nothing is written.
///
/// # Errors
///
/// The `windows` error of the read-only open.
pub(crate) fn open_preserving_access_time(
    path: &Path,
    read_access: FILE_ACCESS_RIGHTS,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
) -> windows::core::Result<GuardedHandle> {
    let guarded_access = read_access | FILE_WRITE_ATTRIBUTES;

    match open_handle(path, guarded_access, flags) {
        Ok(handle) => {
            let access_time_frozen = freeze_last_access(&handle).is_ok();

            Ok(GuardedHandle {
                handle,
                access_time_frozen,
            })
        }
        Err(error) if is_write_refusal(&error) => {
            let handle = open_handle(path, read_access, flags)?;

            Ok(GuardedHandle {
                handle,
                access_time_frozen: false,
            })
        }
        Err(error) => Err(error),
    } // End of match open_handle.
} // End of fn open_preserving_access_time.

/// True when an open failed only because of the attribute-write right.
fn is_write_refusal(error: &windows::core::Error) -> bool {
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let is_denied = code == Some(ERROR_ACCESS_DENIED.0);
    let is_read_only_medium = code == Some(ERROR_WRITE_PROTECT.0);

    is_denied || is_read_only_medium
} // End of fn is_write_refusal.

/// Stops later operations through `handle` from updating the last-access time.
fn freeze_last_access(handle: &OwnedHandle) -> windows::core::Result<()> {
    let unchanged: FILETIME = KEEP_TIME_UNCHANGED;
    // SAFETY: `handle` is open; `unchanged` is a local FILETIME that outlives the call; the
    // creation and last-write pointers are null, so those times are not touched.
    unsafe { SetFileTime(handle.raw(), None, Some(&raw const unchanged), None) }
} // End of fn freeze_last_access.

/// A `GetFileInformationByHandleEx` output structure and its information class.
///
/// # Safety
///
/// `CLASS` must be the information class whose output layout is exactly `Self`.
pub(crate) unsafe trait HandleInfo: Default + Copy {
    /// The information class that fills `Self`.
    const CLASS: FILE_INFO_BY_HANDLE_CLASS;
} // End of trait HandleInfo.

// SAFETY: FileIdInfo returns a FILE_ID_INFO.
unsafe impl HandleInfo for FILE_ID_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileIdInfo;
} // End of impl HandleInfo for FILE_ID_INFO.

// SAFETY: FileStandardInfo returns a FILE_STANDARD_INFO.
unsafe impl HandleInfo for FILE_STANDARD_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileStandardInfo;
} // End of impl HandleInfo for FILE_STANDARD_INFO.

// SAFETY: FileBasicInfo returns a FILE_BASIC_INFO.
unsafe impl HandleInfo for FILE_BASIC_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileBasicInfo;
} // End of impl HandleInfo for FILE_BASIC_INFO.

// SAFETY: FileAttributeTagInfo returns a FILE_ATTRIBUTE_TAG_INFO.
unsafe impl HandleInfo for FILE_ATTRIBUTE_TAG_INFO {
    const CLASS: FILE_INFO_BY_HANDLE_CLASS = FileAttributeTagInfo;
} // End of impl HandleInfo for FILE_ATTRIBUTE_TAG_INFO.

/// Reads one fixed-size information structure from an open handle.
///
/// # Errors
///
/// The `windows` error from `GetFileInformationByHandleEx`.
pub(crate) fn query_info<T: HandleInfo>(handle: &OwnedHandle) -> windows::core::Result<T> {
    let mut info: T = T::default();
    let size: u32 = u32::try_from(size_of::<T>())
        .map_err(|_| windows::core::Error::from(ERROR_INVALID_PARAMETER))?;
    // SAFETY: `info` is a writable `T` of `size` bytes, and `T::CLASS` fills exactly a `T`
    // (the `HandleInfo` contract); the handle is open.
    unsafe { GetFileInformationByHandleEx(handle.raw(), T::CLASS, (&raw mut info).cast(), size) }?;

    Ok(info)
} // End of fn query_info.

/// Reads a path's attributes without opening it (no recall, no time change).
///
/// # Errors
///
/// [`OsError`] with `operation` and the Win32 code.
pub(crate) fn attributes_of(path: &Path, operation: OsOperation) -> Result<u32, OsError> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call.
    let attributes: u32 = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    let is_failure = attributes == INVALID_FILE_ATTRIBUTES;

    if is_failure {
        let code: u32 = last_error_code();

        return Err(from_win32(operation, path_target(path), code));
    } // End of if is_failure.

    Ok(attributes)
} // End of fn attributes_of.

/// The calling thread's last Win32 error code.
pub(crate) fn last_error_code() -> u32 {
    // SAFETY: GetLastError only reads the calling thread's error slot.
    let error = unsafe { GetLastError() };

    error.0
} // End of fn last_error_code.

/// The reparse tag of a path, read through an attribute-only handle on the link itself.
///
/// # Errors
///
/// [`OsError`] with `operation` when the path cannot be opened or queried.
pub(crate) fn reparse_tag_of(path: &Path, operation: OsOperation) -> Result<ReparseTag, OsError> {
    let handle = open_handle(path, FILE_READ_ATTRIBUTES, METADATA_FLAGS)
        .map_err(|error| from_windows(operation, path_target(path), &error))?;
    let info: FILE_ATTRIBUTE_TAG_INFO =
        query_info(&handle).map_err(|error| from_windows(operation, path_target(path), &error))?;

    Ok(ReparseTag(info.ReparseTag))
} // End of fn reparse_tag_of.

/// The error target for a path.
pub(crate) fn path_target(path: &Path) -> OsTarget {
    OsTarget::Path(path.to_path_buf())
} // End of fn path_target.

// ---------------------------------------------------------------------------------------------
// read_dir steps.
// ---------------------------------------------------------------------------------------------

/// Returns `Cancelled` when the token fired.
fn check_cancel(cancel: &CancelToken, directory: &Path) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_| OsError::cancelled(OsOperation::ReadDirectory, path_target(directory)))
} // End of fn check_cancel.

/// Adds a folder issue (no entry name) when the folder was listed without last-access
/// protection, so the scan reports it per folder (plan line 119).
fn report_unsuppressed(opened: &GuardedHandle, directory: &Path, listing: &mut DirListing) {
    let is_unprotected = !opened.access_time_frozen;

    if is_unprotected {
        let error = OsError::new(
            OsOperation::ReadDirectory,
            path_target(directory),
            OsErrorKind::LastAccessNotSuppressed,
        );

        listing.issues.push(EntryIssue { name: None, error });
    } // End of if is_unprotected.
} // End of fn report_unsuppressed.

/// `ERROR_DIRECTORY` (winerror.h): "The directory name is invalid", for a path that is a file.
const ERROR_DIRECTORY_CODE: u32 = 267;

/// Refuses to enumerate a path that is not a folder (`FILE_LIST_DIRECTORY` equals
/// `FILE_READ_DATA`, so a file would open), or a folder with a recall or offline attribute
/// (rule 7).
fn refuse_unlistable(directory: &Path) -> Result<(), OsError> {
    let attributes: u32 = attributes_of(directory, OsOperation::ReadDirectory)?;
    let is_not_folder = !FileAttributes(attributes).is_directory();
    let is_cloud = FileAttributes(attributes).is_cloud_only();

    if is_not_folder {
        return Err(from_win32(
            OsOperation::ReadDirectory,
            path_target(directory),
            ERROR_DIRECTORY_CODE,
        ));
    } // End of if is_not_folder.

    if is_cloud {
        let error = OsError::new(
            OsOperation::ReadDirectory,
            path_target(directory),
            OsErrorKind::CloudNotExpanded,
        );

        return Err(error);
    } // End of if is_cloud.

    Ok(())
} // End of fn refuse_unlistable.

/// Opens a folder for listing, freezing its last-access time where allowed.
fn open_folder(directory: &Path) -> Result<GuardedHandle, OsError> {
    let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

    open_preserving_access_time(directory, access, METADATA_FLAGS)
        .map_err(|error| from_windows(OsOperation::ReadDirectory, path_target(directory), &error))
} // End of fn open_folder.

/// Refuses to list through a junction, mount point or symlink (never followed).
fn refuse_link_folder(handle: &OwnedHandle, directory: &Path) -> Result<(), OsError> {
    let info: FILE_ATTRIBUTE_TAG_INFO = query_info(handle).map_err(|error| {
        from_windows(OsOperation::ReadDirectory, path_target(directory), &error)
    })?;
    let attributes = FileAttributes(info.FileAttributes);
    let is_link = attributes.is_reparse_point() && ReparseTag(info.ReparseTag).is_name_surrogate();
    let is_cloud_unexpanded = attributes.is_cloud_only();

    if is_link {
        let error = OsError::new(
            OsOperation::ReadDirectory,
            path_target(directory),
            OsErrorKind::ReparseNotFollowed,
        );

        return Err(error);
    } // End of if is_link.

    if is_cloud_unexpanded {
        let error = OsError::new(
            OsOperation::ReadDirectory,
            path_target(directory),
            OsErrorKind::CloudNotExpanded,
        );

        return Err(error);
    } // End of if is_cloud_unexpanded.

    Ok(())
} // End of fn refuse_link_folder.

/// The volume serial of the volume an open handle lives on.
fn handle_serial(handle: &OwnedHandle) -> Option<VolumeSerial> {
    let info: FILE_ID_INFO = query_info(handle).ok()?;

    Some(VolumeSerial(info.VolumeSerialNumber))
} // End of fn handle_serial.

/// Which directory information class a listing uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirLayout {
    /// `FILE_ID_EXTD_DIR_INFO`: 128-bit file id and a reparse-tag field.
    Extended,
    /// `FILE_ID_BOTH_DIR_INFO`: 64-bit file id; the tag is in `EaSize` for reparse points.
    Both,
} // End of enum DirLayout.

impl DirLayout {
    /// The information class to request.
    fn class(self) -> FILE_INFO_BY_HANDLE_CLASS {
        match self {
            Self::Extended => FileIdExtdDirectoryInfo,
            Self::Both => FileIdBothDirectoryInfo,
        } // End of match self.
    } // End of fn class.

    /// Where the file name starts inside a record.
    fn name_offset(self) -> usize {
        match self {
            Self::Extended => offset_of!(FILE_ID_EXTD_DIR_INFO, FileName),
            Self::Both => offset_of!(FILE_ID_BOTH_DIR_INFO, FileName),
        } // End of match self.
    } // End of fn name_offset.

    /// The record's file id.
    fn file_id(self, record: &[u8]) -> Option<u128> {
        match self {
            Self::Extended => read_u128(record, offset_of!(FILE_ID_EXTD_DIR_INFO, FileId)),
            Self::Both => {
                read_u64(record, offset_of!(FILE_ID_BOTH_DIR_INFO, FileId)).map(u128::from)
            }
        } // End of match self.
    } // End of fn file_id.

    /// The record's reparse tag, for reparse points only.
    fn reparse_tag(self, record: &[u8], attributes: FileAttributes) -> Option<ReparseTag> {
        let is_reparse = attributes.is_reparse_point();
        let offset: usize = match self {
            Self::Extended => offset_of!(FILE_ID_EXTD_DIR_INFO, ReparsePointTag),
            Self::Both => offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize),
        }; // End of match self.

        is_reparse
            .then(|| read_u32(record, offset))
            .flatten()
            .map(ReparseTag)
    } // End of fn reparse_tag.
} // End of impl DirLayout.

/// A byte buffer whose usable part starts on a [`RECORD_ALIGNMENT`] boundary.
struct AlignedBuffer {
    /// Backing storage, over-allocated by the alignment.
    storage: Vec<u8>,
    /// Offset of the aligned start inside `storage`.
    start: usize,
    /// Usable length.
    len: usize,
} // End of struct AlignedBuffer.

impl AlignedBuffer {
    /// Allocates `len` usable bytes.
    fn new(len: usize) -> Self {
        let storage: Vec<u8> = vec![0; len + RECORD_ALIGNMENT];
        let start: usize = storage
            .as_ptr()
            .align_offset(RECORD_ALIGNMENT)
            .min(RECORD_ALIGNMENT);

        Self {
            storage,
            start,
            len,
        }
    } // End of fn new.

    /// The usable bytes.
    fn bytes(&self) -> &[u8] {
        let end: usize = self.start + self.len;

        self.storage.get(self.start..end).unwrap_or_default()
    } // End of fn bytes.

    /// The usable bytes, writable.
    fn bytes_mut(&mut self) -> &mut [u8] {
        let end: usize = self.start + self.len;

        self.storage.get_mut(self.start..end).unwrap_or_default()
    } // End of fn bytes_mut.
} // End of impl AlignedBuffer.

/// Fills `buffer` with the next batch of records; the Win32 code on failure.
fn fill_batch(
    handle: &OwnedHandle,
    layout: DirLayout,
    buffer: &mut AlignedBuffer,
) -> Result<(), u32> {
    let bytes: &mut [u8] = buffer.bytes_mut();
    let size: u32 = u32::try_from(bytes.len()).map_err(|_| ERROR_INVALID_PARAMETER.0)?;
    // SAFETY: `bytes` is writable for `size` bytes and starts on an 8-byte boundary, as the
    // directory classes require; the handle is an open folder handle.
    let filled = unsafe {
        GetFileInformationByHandleEx(
            handle.raw(),
            layout.class(),
            bytes.as_mut_ptr().cast(),
            size,
        )
    };

    filled.map_err(|error| win32_from_hresult(error.code().0).unwrap_or(u32::MAX))
} // End of fn fill_batch.

/// True for the codes a file system returns when it does not support the extended class.
fn is_unsupported_class(code: u32) -> bool {
    code == ERROR_INVALID_PARAMETER.0
        || code == ERROR_INVALID_LEVEL
        || code == ERROR_NOT_SUPPORTED.0
} // End of fn is_unsupported_class.

/// True when the first batch failed because the file system lacks the extended class; the
/// fallback to [`DirLayout::Both`] is tried once, so a second refusal ends the listing.
fn can_fall_back(is_first_batch: bool, layout: DirLayout, code: u32) -> bool {
    let is_extended = layout == DirLayout::Extended;

    is_first_batch && is_extended && is_unsupported_class(code)
} // End of fn can_fall_back.

/// Reads every record of an open folder, batch by batch, checking `cancel` between batches.
fn enumerate(
    handle: &OwnedHandle,
    directory: &Path,
    cancel: &CancelToken,
) -> Result<Vec<RawEntry>, OsError> {
    let mut buffer = AlignedBuffer::new(LISTING_BUFFER_BYTES);
    let mut layout = DirLayout::Extended;
    let mut records: Vec<RawEntry> = Vec::new();
    let mut is_first_batch = true;

    loop {
        check_cancel(cancel, directory)?;

        match fill_batch(handle, layout, &mut buffer) {
            Ok(()) => parse_batch(buffer.bytes(), layout, directory, &mut records)?,
            Err(code) if code == ERROR_NO_MORE_FILES.0 => break,
            Err(code) if can_fall_back(is_first_batch, layout, code) => {
                layout = DirLayout::Both;
                continue;
            }
            Err(code) => {
                return Err(from_win32(
                    OsOperation::ReadDirectory,
                    path_target(directory),
                    code,
                ));
            }
        } // End of match fill_batch.

        is_first_batch = false;
    } // End of loop over batches.

    Ok(records)
} // End of fn enumerate.

/// One directory record, decoded but not yet turned into [`EntryMetadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawEntry {
    /// The entry name.
    name: OsString,
    /// Creation, last-access and last-write times (raw FILETIME ticks).
    times: [i64; 3],
    /// `EndOfFile`.
    end_of_file: i64,
    /// `AllocationSize`.
    allocation: i64,
    /// Raw attributes.
    attributes: FileAttributes,
    /// The reparse tag, for reparse points.
    reparse_tag: Option<ReparseTag>,
    /// The file id within the volume.
    file_id: Option<u128>,
} // End of struct RawEntry.

impl RawEntry {
    /// Builds the portable metadata; the file key needs the folder's volume serial.
    fn into_metadata(self, serial: Option<VolumeSerial>) -> EntryMetadata {
        let [created, last_access, last_write] = self.times;
        let file_key: Option<FileKey> = serial.zip(self.file_id).map(|(volume, id)| FileKey {
            volume,
            file: FileId(id),
        });

        EntryMetadata {
            name: self.name,
            file_key,
            logical_size: u64::try_from(self.end_of_file).unwrap_or(0),
            allocated_size: u64::try_from(self.allocation).ok(),
            attributes: self.attributes,
            reparse_tag: self.reparse_tag,
            times: Timestamps {
                created: to_file_time(created),
                last_write: to_file_time(last_write),
                last_access: to_file_time(last_access),
            },
            link_count: None,
        }
    } // End of fn into_metadata.
} // End of impl RawEntry.

/// Decodes the records of one batch, skipping `.` and `..`.
fn parse_batch(
    bytes: &[u8],
    layout: DirLayout,
    directory: &Path,
    records: &mut Vec<RawEntry>,
) -> Result<(), OsError> {
    let mut offset: usize = 0;

    loop {
        let record: &[u8] = bytes.get(offset..).unwrap_or_default();
        let parsed: Option<RawEntry> = parse_record(record, layout);
        let Some(entry) = parsed else {
            return Err(malformed_listing(directory));
        }; // End of let-else entry.
        let is_dot_entry = entry.name == "." || entry.name == "..";

        if !is_dot_entry {
            records.push(entry);
        } // End of if not a dot entry.

        let next: usize = read_u32(record, 0).map_or(0, |value| value as usize);
        let is_last = next == 0;

        if is_last {
            break;
        } // End of if is_last.

        offset = offset
            .checked_add(next)
            .ok_or_else(|| malformed_listing(directory))?;
    } // End of loop over records.

    Ok(())
} // End of fn parse_batch.

/// The error for a batch whose records do not fit the buffer.
fn malformed_listing(directory: &Path) -> OsError {
    OsError::new(
        OsOperation::ReadDirectory,
        path_target(directory),
        OsErrorKind::InvalidData,
    )
} // End of fn malformed_listing.

/// Decodes one record; `None` when it is truncated.
fn parse_record(record: &[u8], layout: DirLayout) -> Option<RawEntry> {
    let attributes = FileAttributes(read_u32(
        record,
        offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes),
    )?);
    let name_length: usize =
        read_u32(record, offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength))? as usize;
    let name_start: usize = layout.name_offset();
    let name_bytes: &[u8] = record.get(name_start..name_start.checked_add(name_length)?)?;

    Some(RawEntry {
        name: decode_name(name_bytes),
        times: [
            read_i64(record, offset_of!(FILE_ID_BOTH_DIR_INFO, CreationTime))?,
            read_i64(record, offset_of!(FILE_ID_BOTH_DIR_INFO, LastAccessTime))?,
            read_i64(record, offset_of!(FILE_ID_BOTH_DIR_INFO, LastWriteTime))?,
        ],
        end_of_file: read_i64(record, offset_of!(FILE_ID_BOTH_DIR_INFO, EndOfFile))?,
        allocation: read_i64(record, offset_of!(FILE_ID_BOTH_DIR_INFO, AllocationSize))?,
        attributes,
        reparse_tag: layout.reparse_tag(record, attributes),
        file_id: layout.file_id(record).filter(|id| *id != 0),
    })
} // End of fn parse_record.

/// Decodes a UTF-16LE name (unpaired surrogates kept, as Windows allows them).
fn decode_name(bytes: &[u8]) -> OsString {
    let (pairs, _odd_byte) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();

    OsString::from_wide(&units)
} // End of fn decode_name.

/// Reads a little-endian `u32` at `at`.
fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let field: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;

    Some(u32::from_le_bytes(field))
} // End of fn read_u32.

/// Reads a little-endian `u64` at `at`.
fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    let field: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;

    Some(u64::from_le_bytes(field))
} // End of fn read_u64.

/// Reads a little-endian `i64` at `at`.
fn read_i64(bytes: &[u8], at: usize) -> Option<i64> {
    let field: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;

    Some(i64::from_le_bytes(field))
} // End of fn read_i64.

/// Reads a little-endian `u128` at `at` (a `FILE_ID_128`).
fn read_u128(bytes: &[u8], at: usize) -> Option<u128> {
    let field: [u8; 16] = bytes.get(at..at.checked_add(16)?)?.try_into().ok()?;

    Some(u128::from_le_bytes(field))
} // End of fn read_u128.

/// A raw FILETIME as [`FileTime`]; `None` for zero (not set) or negative values.
fn to_file_time(raw: i64) -> Option<FileTime> {
    u64::try_from(raw)
        .ok()
        .filter(|ticks| *ticks != 0)
        .map(FileTime)
} // End of fn to_file_time.

/// True when the listed `AllocationSize` may not be the space the file really uses, so
/// `GetCompressedFileSizeW` is asked (A.3.4): compressed, sparse or WOF-tagged files, and any
/// file whose allocation is below its length. Measured on NTFS (Phase 1): WOF-compressed
/// files are listed without the reparse attribute or tag and with `AllocationSize` 0, so the
/// last rule is what finds them. Cloud entries, links (name surrogates) and folders never
/// qualify.
fn needs_true_size(entry: &EntryMetadata) -> bool {
    let attributes: FileAttributes = entry.attributes;
    let tag: Option<ReparseTag> = entry.reparse_tag;
    let is_packed = attributes.contains(FileAttributes::COMPRESSED)
        || attributes.contains(FileAttributes::SPARSE_FILE);
    let is_wof = tag.is_some_and(|value| value.0 == ReparseTag::WOF);
    let is_under_allocated = entry
        .allocated_size
        .is_some_and(|allocated| allocated < entry.logical_size);
    let is_cloud = attributes.is_cloud_only() || tag.is_some_and(ReparseTag::is_cloud);
    // GetCompressedFileSizeW works by path and would follow a symlink to its target.
    let is_link = tag.is_some_and(ReparseTag::is_name_surrogate);
    let is_file = !attributes.is_directory();

    is_file && (is_packed || is_wof || is_under_allocated) && !is_cloud && !is_link
} // End of fn needs_true_size.

/// The bytes of disk storage a file really uses (`GetCompressedFileSizeW`).
///
/// # Errors
///
/// [`OsError`] with operation `ReadMetadata`.
pub fn compressed_size(path: &Path) -> Result<u64, OsError> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    let mut high: u32 = 0;
    // SAFETY: `wide` is a NUL-terminated path and `high` a local; both outlive the call.
    let low: u32 = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&raw mut high)) };
    let may_be_failure = low == INVALID_FILE_SIZE;
    let code: u32 = if may_be_failure { last_error_code() } else { 0 };
    let is_failure = may_be_failure && code != 0;

    if is_failure {
        return Err(from_win32(
            OsOperation::ReadMetadata,
            path_target(path),
            code,
        ));
    } // End of if is_failure.

    Ok((u64::from(high) << 32) | u64::from(low))
} // End of fn compressed_size.

/// Reads a file's link count through an attribute-only handle.
fn read_link_count(path: &Path) -> Result<u32, OsError> {
    let handle = open_handle(path, FILE_READ_ATTRIBUTES, METADATA_FLAGS)
        .map_err(|error| from_windows(OsOperation::ReadMetadata, path_target(path), &error))?;
    let info: FILE_STANDARD_INFO = query_info(&handle)
        .map_err(|error| from_windows(OsOperation::ReadMetadata, path_target(path), &error))?;

    Ok(info.NumberOfLinks)
} // End of fn read_link_count.

/// Adds an issue for one named entry.
fn push_issue(listing: &mut DirListing, name: &OsString, error: OsError) {
    listing.issues.push(EntryIssue {
        name: Some(name.clone()),
        error,
    });
} // End of fn push_issue.

// ---------------------------------------------------------------------------------------------
// metadata steps.
// ---------------------------------------------------------------------------------------------

/// The name a root entry gets: its last component, or the whole path for a drive root.
fn entry_name(path: &Path) -> OsString {
    path.file_name()
        .map_or_else(|| path.as_os_str().to_os_string(), ToOwned::to_owned)
} // End of fn entry_name.

/// Metadata of a cloud placeholder, from attributes alone (never opened).
fn cloud_metadata(path: &Path, attributes: u32) -> EntryMetadata {
    EntryMetadata {
        name: entry_name(path),
        file_key: None,
        logical_size: 0,
        allocated_size: None,
        attributes: FileAttributes(attributes),
        reparse_tag: None,
        times: Timestamps::default(),
        link_count: None,
    }
} // End of fn cloud_metadata.

/// Metadata of a local path through one attribute-only handle on the path itself.
fn read_metadata_by_handle(path: &Path) -> Result<EntryMetadata, OsError> {
    let to_error = |error: windows::core::Error| {
        from_windows(OsOperation::ReadMetadata, path_target(path), &error)
    };
    let handle: OwnedHandle =
        open_handle(path, FILE_READ_ATTRIBUTES, METADATA_FLAGS).map_err(to_error)?;
    let basic: FILE_BASIC_INFO = query_info(&handle).map_err(to_error)?;
    let standard: FILE_STANDARD_INFO = query_info(&handle).map_err(to_error)?;
    let tag_info: Option<FILE_ATTRIBUTE_TAG_INFO> = query_info(&handle).ok();
    let id_info: Option<FILE_ID_INFO> = query_info(&handle).ok();
    let attributes = FileAttributes(basic.FileAttributes);
    let reparse_tag: Option<ReparseTag> = tag_info
        .filter(|_| attributes.is_reparse_point())
        .map(|info| ReparseTag(info.ReparseTag));
    let mut entry = EntryMetadata {
        name: entry_name(path),
        file_key: id_info.map(file_key_from_id_info),
        logical_size: u64::try_from(standard.EndOfFile).unwrap_or(0),
        allocated_size: u64::try_from(standard.AllocationSize).ok(),
        attributes,
        reparse_tag,
        times: Timestamps {
            created: to_file_time(basic.CreationTime),
            last_write: to_file_time(basic.LastWriteTime),
            last_access: to_file_time(basic.LastAccessTime),
        },
        link_count: Some(standard.NumberOfLinks),
    };
    let wants_true_size = needs_true_size(&entry);

    if wants_true_size {
        // An unreadable true size is left unknown rather than guessed.
        entry.allocated_size = compressed_size(path).ok();
    } // End of if wants_true_size.

    Ok(entry)
} // End of fn read_metadata_by_handle.

/// The file key from a `FILE_ID_INFO`.
fn file_key_from_id_info(info: FILE_ID_INFO) -> FileKey {
    FileKey {
        volume: VolumeSerial(info.VolumeSerialNumber),
        file: FileId(u128::from_le_bytes(info.FileId.Identifier)),
    }
} // End of fn file_key_from_id_info.

#[cfg(test)]
mod tests {
    use super::*;

    fn record(layout: DirLayout, name: &str, attributes: u32, tag: u32, id: u64) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_start = layout.name_offset();
        let mut bytes = vec![0_u8; name_start + units.len() * 2];
        let put = |bytes: &mut Vec<u8>, at: usize, value: &[u8]| {
            bytes[at..at + value.len()].copy_from_slice(value);
        };

        put(
            &mut bytes,
            offset_of!(FILE_ID_BOTH_DIR_INFO, EndOfFile),
            &1000_i64.to_le_bytes(),
        );
        put(
            &mut bytes,
            offset_of!(FILE_ID_BOTH_DIR_INFO, AllocationSize),
            &4096_i64.to_le_bytes(),
        );
        put(
            &mut bytes,
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes),
            &attributes.to_le_bytes(),
        );
        put(
            &mut bytes,
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength),
            &u32::try_from(units.len() * 2).unwrap().to_le_bytes(),
        );
        put(
            &mut bytes,
            offset_of!(FILE_ID_BOTH_DIR_INFO, LastWriteTime),
            &7_i64.to_le_bytes(),
        );
        match layout {
            DirLayout::Extended => {
                put(
                    &mut bytes,
                    offset_of!(FILE_ID_EXTD_DIR_INFO, ReparsePointTag),
                    &tag.to_le_bytes(),
                );
                put(
                    &mut bytes,
                    offset_of!(FILE_ID_EXTD_DIR_INFO, FileId),
                    &u128::from(id).to_le_bytes(),
                );
            }
            DirLayout::Both => {
                put(
                    &mut bytes,
                    offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize),
                    &tag.to_le_bytes(),
                );
                put(
                    &mut bytes,
                    offset_of!(FILE_ID_BOTH_DIR_INFO, FileId),
                    &id.to_le_bytes(),
                );
            }
        }
        for (index, unit) in units.iter().enumerate() {
            put(&mut bytes, name_start + index * 2, &unit.to_le_bytes());
        }
        bytes
    } // End of fn record.

    #[test]
    fn common_fields_share_offsets_in_both_layouts() {
        assert_eq!(
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes),
            offset_of!(FILE_ID_EXTD_DIR_INFO, FileAttributes)
        );
        assert_eq!(
            offset_of!(FILE_ID_BOTH_DIR_INFO, EndOfFile),
            offset_of!(FILE_ID_EXTD_DIR_INFO, EndOfFile)
        );
        assert_eq!(
            offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength),
            offset_of!(FILE_ID_EXTD_DIR_INFO, FileNameLength)
        );
    } // End of fn common_fields_share_offsets_in_both_layouts.

    #[test]
    fn extended_records_decode_name_sizes_tag_and_id() {
        let bytes = record(DirLayout::Extended, "a.txt", 0x420, ReparseTag::WOF, 42);

        let entry = parse_record(&bytes, DirLayout::Extended).unwrap();

        assert_eq!(entry.name, OsString::from("a.txt"));
        assert_eq!(entry.end_of_file, 1000);
        assert_eq!(entry.allocation, 4096);
        assert_eq!(entry.reparse_tag, Some(ReparseTag(ReparseTag::WOF)));
        assert_eq!(entry.file_id, Some(42));
        assert_eq!(entry.times[2], 7);
    } // End of fn extended_records_decode_name_sizes_tag_and_id.

    #[test]
    fn both_records_read_the_tag_from_ea_size_only_for_reparse_points() {
        let linked = record(DirLayout::Both, "j", 0x410, ReparseTag::MOUNT_POINT, 9);
        let plain = record(DirLayout::Both, "f", 0x20, 77, 9);

        let linked_entry = parse_record(&linked, DirLayout::Both).unwrap();
        let plain_entry = parse_record(&plain, DirLayout::Both).unwrap();

        assert_eq!(
            linked_entry.reparse_tag,
            Some(ReparseTag(ReparseTag::MOUNT_POINT))
        );
        assert_eq!(plain_entry.reparse_tag, None);
        assert_eq!(plain_entry.file_id, Some(9));
    } // End of fn both_records_read_the_tag_from_ea_size_only_for_reparse_points.

    #[test]
    fn truncated_records_are_rejected_and_batches_report_invalid_data() {
        let bytes = record(DirLayout::Extended, "long-name", 0x20, 0, 1);
        let truncated = &bytes[..bytes.len() - 2];

        assert!(parse_record(truncated, DirLayout::Extended).is_none());

        let mut records = Vec::new();
        let error = parse_batch(
            truncated,
            DirLayout::Extended,
            Path::new("D:\\x"),
            &mut records,
        )
        .unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::InvalidData);
    } // End of fn truncated_records_are_rejected_and_batches_report_invalid_data.

    #[test]
    fn batches_skip_dot_entries_and_follow_next_offsets() {
        let mut first = record(DirLayout::Both, ".", 0x10, 0, 5);
        let second = record(DirLayout::Both, "b", 0x20, 0, 6);
        let padded = first.len().next_multiple_of(8);
        first.resize(padded, 0);
        first[0..4].copy_from_slice(&u32::try_from(padded).unwrap().to_le_bytes());
        first.extend_from_slice(&second);

        let mut records = Vec::new();
        parse_batch(&first, DirLayout::Both, Path::new("D:\\x"), &mut records).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, OsString::from("b"));
    } // End of fn batches_skip_dot_entries_and_follow_next_offsets.

    fn sized(attributes: u32, tag: Option<u32>, logical: u64, allocated: u64) -> EntryMetadata {
        EntryMetadata {
            name: OsString::from("x"),
            file_key: None,
            logical_size: logical,
            allocated_size: Some(allocated),
            attributes: FileAttributes(attributes),
            reparse_tag: tag.map(ReparseTag),
            times: Timestamps::default(),
            link_count: None,
        }
    } // End of fn sized.

    #[test]
    fn true_size_is_asked_for_packed_and_under_allocated_files_only() {
        let cloud = FileAttributes::SPARSE_FILE | FileAttributes::RECALL_ON_DATA_ACCESS;
        let folder = FileAttributes::COMPRESSED | FileAttributes::DIRECTORY;

        assert!(needs_true_size(&sized(
            FileAttributes::COMPRESSED,
            None,
            10,
            10
        )));
        assert!(needs_true_size(&sized(
            FileAttributes::SPARSE_FILE,
            None,
            10,
            10
        )));
        assert!(needs_true_size(&sized(
            FileAttributes::REPARSE_POINT,
            Some(ReparseTag::WOF),
            10,
            10
        )));
        assert!(
            needs_true_size(&sized(0x20, None, 2_097_152, 0)),
            "WOF as listed on NTFS"
        );
        assert!(
            !needs_true_size(&sized(0x20, None, 100, 104)),
            "resident file"
        );
        assert!(!needs_true_size(&sized(cloud, None, 10, 0)));
        assert!(!needs_true_size(&sized(folder, None, 0, 0)));
        assert!(!needs_true_size(&sized(0x20, None, 4096, 4096)));
    } // End of fn true_size_is_asked_for_packed_and_under_allocated_files_only.

    #[test]
    fn zero_and_negative_file_times_are_unset() {
        assert_eq!(to_file_time(0), None);
        assert_eq!(to_file_time(-5), None);
        assert_eq!(to_file_time(12), Some(FileTime(12)));
    } // End of fn zero_and_negative_file_times_are_unset.

    #[test]
    fn resource_capabilities_are_unavailable_with_a_limitation() {
        let source = WindowsVolumeSource::new();

        assert!(
            source
                .capability(Capability::DirectoryEnumeration)
                .is_usable()
        );
        let status = source.capability(Capability::GpuCounters);
        assert!(!status.is_usable());
        assert_eq!(status.limitation().unwrap().what().id(), NOT_STORAGE_WHAT);
    } // End of fn resource_capabilities_are_unavailable_with_a_limitation.

    #[test]
    fn measure_listing_allocation_against_compressed_size() {
        use candor_testkit::windows_fixtures::{
            WofAlgorithm, compress_ntfs, compress_wof, make_sparse,
        };

        let sandbox = match candor_testkit::Sandbox::new("walker-raw-sizes") {
            Ok(created) => created,
            Err(candor_testkit::SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                return;
            }
            Err(other) => panic!("sandbox: {other}"),
        };
        let size: u64 = 2 * 1024 * 1024;
        for name in ["plain.bin", "ntfs.bin", "wof.bin", "sparse.bin"] {
            sandbox.tree().file_filled(name, size, b'c').unwrap();
        }
        compress_ntfs(&sandbox, "ntfs.bin").unwrap();
        compress_wof(&sandbox, "wof.bin", WofAlgorithm::Xpress4k).unwrap();
        make_sparse(&sandbox, "sparse.bin", 0, size / 2).unwrap();
        for (name, small_size) in [
            ("tiny.bin", 100),
            ("small-wof.bin", 3000),
            ("page-wof.bin", 5000),
        ] {
            sandbox.tree().file_filled(name, small_size, b'c').unwrap();
        }
        compress_wof(&sandbox, "small-wof.bin", WofAlgorithm::Xpress4k).unwrap();
        compress_wof(&sandbox, "page-wof.bin", WofAlgorithm::Xpress4k).unwrap();
        let opened = open_folder(sandbox.path()).unwrap();
        let mut probe_buffer = AlignedBuffer::new(LISTING_BUFFER_BYTES);
        let extended = fill_batch(&opened.handle, DirLayout::Extended, &mut probe_buffer);
        eprintln!(
            "MEASURE FileIdExtdDirectoryInfo on the test volume: {extended:?} (Ok = supported)"
        );
        let reopened = open_folder(sandbox.path()).unwrap();

        let records = enumerate(&reopened.handle, sandbox.path(), &CancelToken::new()).unwrap();

        assert!(extended.is_ok());
        for record in records {
            let path = sandbox.path().join(&record.name);
            let true_size = compressed_size(&path).unwrap();
            eprintln!(
                "MEASURE raw {}: EndOfFile={} directory AllocationSize={} GetCompressedFileSizeW={} attributes=0x{:X} tag={:?}",
                record.name.to_string_lossy(),
                record.end_of_file,
                record.allocation,
                true_size,
                record.attributes.0,
                record.reparse_tag
            );
            assert!(true_size <= size);
        }
    } // End of fn measure_listing_allocation_against_compressed_size.

    #[test]
    fn aligned_buffers_start_on_an_eight_byte_boundary() {
        let mut buffer = AlignedBuffer::new(100);

        assert_eq!(buffer.bytes().len(), 100);
        assert_eq!(
            buffer.bytes_mut().as_ptr().align_offset(RECORD_ALIGNMENT),
            0
        );
    } // End of fn aligned_buffers_start_on_an_eight_byte_boundary.
} // End of mod tests.
