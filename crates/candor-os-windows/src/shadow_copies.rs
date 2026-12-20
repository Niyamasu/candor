//! `ShadowCopySource` through `IVssBackupComponents` (part H.2.2; admin: the elevated helper
//! only).
//!
//! Listing: `CreateVssBackupComponents`, `InitializeForBackup`, `SetContext(VSS_CTX_ALL)`,
//! `Query(VSS_OBJECT_SNAPSHOT)`; each snapshot's id, device object, original volume and
//! creation time are copied out and the properties are freed with
//! `VssFreeSnapshotProperties`. Copy-out: the snapshot is confirmed again by id
//! (`GetSnapshotProperties`, same device), the volume-relative path is checked (no `..`,
//! drive, stream or empty part), the file `<device>\<relative path>` is opened for reading
//! without following a final reparse point, its final NT path must stay inside the snapshot
//! device and the unelevated caller's token must be granted read access to it
//! ([`crate::caller_access`]). The destination folder is held by handle with no reparse point
//! in any component ([`crate::held_folder`]), the caller's destination check runs on its final
//! path, and the file is created new relative to that handle (never replacing a file). A partial
//! destination left by a failure or a cancellation is deleted through its own handle. Candor
//! never creates, deletes, reverts or resizes a snapshot: the
//! vtable below declares only the four methods used.
//!
//! `IVssBackupComponents` is a C++ interface that the `windows` crate does not expose, so its
//! vtable is declared here from `vsbackup.h` (method order unverified on a live system: the
//! listing test is an ignored VM test). `vssapi.dll` is linked with `raw-dylib`.

use std::ffi::{OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;

use candor_os::{
    CancelToken, FileAttributes, FileTime, OsError, OsErrorKind, OsOperation, OsTarget, ShadowCopy,
    ShadowCopySource, WideText,
};
use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows::Win32::Storage::Vss::{
    IVssEnumObject, VSS_CTX_ALL, VSS_OBJECT_NONE, VSS_OBJECT_PROP, VSS_OBJECT_SNAPSHOT,
    VSS_OBJECT_TYPE, VSS_SNAPSHOT_PROP,
};
use windows::core::{GUID, HRESULT, Interface, PCWSTR};

use crate::caller_access::{CallerToken, is_inside_snapshot, nt_path_of};
use crate::com::ComApartment;
use crate::error::from_windows;
use crate::held_folder::{HeldFolder, NewFile};

/// The bytes copied per read.
const COPY_CHUNK_BYTES: usize = 1024 * 1024;

/// The prefix every snapshot device object has.
const DEVICE_PREFIX: &str = r"\\?\GLOBALROOT\Device\";

/// `E_ACCESSDENIED`: "the caller is not an administrator or a backup operator".
const E_ACCESSDENIED: i32 = 0x8007_0005_u32.cast_signed();

#[link(name = "vssapi", kind = "raw-dylib")]
unsafe extern "system" {
    /// Creates an `IVssBackupComponents` object (`vsbackup.h`).
    fn CreateVssBackupComponentsInternal(backup: *mut *mut c_void) -> HRESULT;

    /// Frees the strings of a `VSS_SNAPSHOT_PROP` (`vsbackup.h`).
    fn VssFreeSnapshotPropertiesInternal(properties: *mut VSS_SNAPSHOT_PROP);
}

/// `IUnknown::Release`.
type ReleaseFn = unsafe extern "system" fn(this: *mut c_void) -> u32;
/// `IVssBackupComponents::InitializeForBackup(BSTR)`.
type InitializeForBackupFn = unsafe extern "system" fn(this: *mut c_void, xml: *mut u16) -> HRESULT;
/// `IVssBackupComponents::SetContext(LONG)`.
type SetContextFn = unsafe extern "system" fn(this: *mut c_void, context: i32) -> HRESULT;
/// `IVssBackupComponents::GetSnapshotProperties(VSS_ID, VSS_SNAPSHOT_PROP*)`.
type GetSnapshotPropertiesFn = unsafe extern "system" fn(
    this: *mut c_void,
    snapshot: GUID,
    properties: *mut VSS_SNAPSHOT_PROP,
) -> HRESULT;
/// `IVssBackupComponents::Query(VSS_ID, VSS_OBJECT_TYPE, VSS_OBJECT_TYPE, IVssEnumObject**)`.
type QueryFn = unsafe extern "system" fn(
    this: *mut c_void,
    queried: GUID,
    queried_type: VSS_OBJECT_TYPE,
    returned_type: VSS_OBJECT_TYPE,
    found: *mut *mut c_void,
) -> HRESULT;

/// The vtable of `IVssBackupComponents` (`vsbackup.h` order): `IUnknown`, 2 methods,
/// `InitializeForBackup` (slot 2), 29 methods, `SetContext` (32), 6 methods (snapshot set
/// creation and deletion, never called), `GetSnapshotProperties` (39), `Query` (40). Later
/// slots are not declared.
#[repr(C)]
struct BackupComponentsVtbl {
    /// `QueryInterface`, `AddRef` (unused).
    _unknown: [usize; 2],
    /// `Release`.
    release: ReleaseFn,
    /// `GetWriterComponentsCount`, `GetWriterComponents` (unused).
    _before_initialize: [usize; 2],
    /// `InitializeForBackup`.
    initialize_for_backup: InitializeForBackupFn,
    /// `SetBackupState` to `PostRestore` (unused).
    _before_set_context: [usize; 29],
    /// `SetContext`.
    set_context: SetContextFn,
    /// `StartSnapshotSet` to `BreakSnapshotSet` (never called).
    _snapshot_set_methods: [usize; 6],
    /// `GetSnapshotProperties`.
    get_snapshot_properties: GetSnapshotPropertiesFn,
    /// `Query`.
    query: QueryFn,
} // End of struct BackupComponentsVtbl.

/// An owned `IVssBackupComponents` pointer, released on drop.
struct BackupComponents {
    /// The interface pointer (its first field points at the vtable).
    this: NonNull<c_void>,
} // End of struct BackupComponents.

impl BackupComponents {
    /// Takes ownership of one reference.
    ///
    /// # Safety
    ///
    /// `this` must be a valid `IVssBackupComponents` pointer holding one reference that the
    /// caller gives away; it must not be released elsewhere.
    pub(crate) unsafe fn from_raw(this: NonNull<c_void>) -> Self {
        Self { this }
    } // End of fn from_raw.

    /// Creates a backup-components object.
    fn create() -> windows::core::Result<Self> {
        let mut raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: `raw` is a valid out-pointer; on success it receives one owned reference.
        let created: HRESULT = unsafe { CreateVssBackupComponentsInternal(&raw mut raw) };

        created.ok()?;

        let this: NonNull<c_void> =
            NonNull::new(raw).ok_or_else(|| windows::core::Error::from(HRESULT(-1)))?;

        // SAFETY: `this` came from a successful create call and is owned only here.
        Ok(unsafe { Self::from_raw(this) })
    } // End of fn create.

    /// The vtable.
    fn vtable(&self) -> &BackupComponentsVtbl {
        let object: *const *const BackupComponentsVtbl = self.this.as_ptr().cast_const().cast();
        // SAFETY: a COM object starts with its vtable pointer, and `self` keeps the object alive.
        let table: *const BackupComponentsVtbl = unsafe { *object };
        // SAFETY: the vtable is static data of the VSS module and outlives the object.
        unsafe { &*table }
    } // End of fn vtable.

    /// `InitializeForBackup(NULL)` then `SetContext(VSS_CTX_ALL)`: required before a query.
    fn prepare(&self) -> windows::core::Result<()> {
        let initialize: InitializeForBackupFn = self.vtable().initialize_for_backup;
        let set_context: SetContextFn = self.vtable().set_context;
        // SAFETY: `this` is a live object; a null BSTR means "no saved document".
        let initialized: HRESULT = unsafe { initialize(self.this.as_ptr(), std::ptr::null_mut()) };

        initialized.ok()?;

        // SAFETY: `this` is a live, initialized object; the context is a documented value.
        let context_set: HRESULT = unsafe { set_context(self.this.as_ptr(), VSS_CTX_ALL.0) };

        context_set.ok()
    } // End of fn prepare.

    /// Every snapshot.
    fn query_snapshots(&self) -> windows::core::Result<IVssEnumObject> {
        let query: QueryFn = self.vtable().query;
        let mut raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: `this` is live and prepared; `raw` is a valid out-pointer that receives one
        // owned `IVssEnumObject` reference on success.
        let queried: HRESULT = unsafe {
            query(
                self.this.as_ptr(),
                GUID::zeroed(),
                VSS_OBJECT_NONE,
                VSS_OBJECT_SNAPSHOT,
                &raw mut raw,
            )
        };

        queried.ok()?;

        let is_null = raw.is_null();

        if is_null {
            return Err(windows::core::Error::from(HRESULT(-1)));
        } // End of if is_null.

        // SAFETY: `raw` is a non-null enumerator holding one reference given to us.
        Ok(unsafe { IVssEnumObject::from_raw(raw) })
    } // End of fn query_snapshots.

    /// The properties of one snapshot, copied out and freed.
    fn snapshot(&self, id: GUID) -> windows::core::Result<ShadowCopy> {
        let get: GetSnapshotPropertiesFn = self.vtable().get_snapshot_properties;
        let mut properties = VSS_SNAPSHOT_PROP::default();
        // SAFETY: `this` is live and prepared; `properties` is a valid out-structure whose
        // strings are freed by `take_snapshot`.
        let found: HRESULT = unsafe { get(self.this.as_ptr(), id, &raw mut properties) };

        found.ok()?;
        Ok(take_snapshot(&mut properties))
    } // End of fn snapshot.
} // End of impl BackupComponents.

impl Drop for BackupComponents {
    fn drop(&mut self) {
        let release: ReleaseFn = self.vtable().release;

        // SAFETY: releases the one reference this value owns, exactly once.
        let _remaining: u32 = unsafe { release(self.this.as_ptr()) };
    } // End of fn drop.
} // End of impl Drop for BackupComponents.

/// Copies a snapshot's fields and frees its strings.
fn take_snapshot(properties: &mut VSS_SNAPSHOT_PROP) -> ShadowCopy {
    let id: WideText = WideText::from(guid_text(&properties.m_SnapshotId).as_str());
    // SAFETY: the strings were allocated by VSS and are null or NUL-terminated.
    let device: WideText = unsafe { wide_text(properties.m_pwszSnapshotDeviceObject) };
    // SAFETY: as above.
    let original_volume: WideText = unsafe { wide_text(properties.m_pwszOriginalVolumeName) };
    let created_at = FileTime(u64::try_from(properties.m_tsCreationTimestamp).unwrap_or(0));

    // SAFETY: frees the strings VSS allocated in `properties`, once; they are not read again.
    unsafe { VssFreeSnapshotPropertiesInternal(properties) };

    ShadowCopy {
        id,
        device,
        original_volume,
        created_at,
    }
} // End of fn take_snapshot.

/// The GUID as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (upper-case hex, no braces): the form
/// the protocol carries and [`GUID::try_from`] parses back.
#[must_use]
pub fn guid_text(id: &GUID) -> String {
    let [d0, d1, d2, d3, d4, d5, d6, d7] = id.data4;

    format!(
        "{:08X}-{:04X}-{:04X}-{d0:02X}{d1:02X}-{d2:02X}{d3:02X}{d4:02X}{d5:02X}{d6:02X}{d7:02X}",
        id.data1, id.data2, id.data3
    )
} // End of fn guid_text.

/// Copies a NUL-terminated wide string (empty for null).
///
/// # Safety
///
/// `text` is null or points at a NUL-terminated UTF-16 string valid for this call.
unsafe fn wide_text(text: *mut u16) -> WideText {
    let is_null = text.is_null();

    if is_null {
        return WideText::from_units(Vec::new());
    } // End of if is_null.

    let pointer: PCWSTR = PCWSTR(text);
    // SAFETY: the caller guarantees a non-null (checked above), NUL-terminated string that
    // stays valid for this call; the slice is copied before returning.
    let units: &[u16] = unsafe { pointer.as_wide() };

    WideText::from_units(units.to_vec())
} // End of fn wide_text.

/// The final check of a copy-out destination, run on the path resolved by handle right before
/// the file is created (protected paths, exclusions, other volume).
pub trait DestinationCheck: Send + Sync {
    /// True when `final_destination` (the held folder's final path plus the file name) may be
    /// created as a copy of a file from `shadow`.
    fn allows(&self, shadow: &ShadowCopy, final_destination: &Path) -> bool;
} // End of trait DestinationCheck.

/// What a copy-out needs besides the request: the caller whose read access is checked and the
/// final destination check.
#[derive(Clone, Copy)]
pub struct CopyPolicy<'a> {
    /// The unelevated caller's token.
    pub caller: &'a CallerToken,
    /// The destination check run on the final path.
    pub destination: &'a dyn DestinationCheck,
} // End of struct CopyPolicy.

impl std::fmt::Debug for CopyPolicy<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CopyPolicy")
            .field("caller", self.caller)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for CopyPolicy.

/// The Volume Shadow Copy implementation of [`ShadowCopySource`]. Built with [`Self::new`] it
/// lists only and refuses every copy-out (`AccessDenied`); [`Self::for_copy`] adds the policy
/// a copy-out needs.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsShadowCopies<'a> {
    /// The copy-out policy; `None` refuses copies.
    copy: Option<CopyPolicy<'a>>,
} // End of struct WindowsShadowCopies.

impl<'a> WindowsShadowCopies<'a> {
    /// A source that lists snapshots and refuses copy-out.
    #[must_use]
    pub fn new() -> Self {
        Self { copy: None }
    } // End of fn new.

    /// A source that lists snapshots and copies out under `policy`.
    #[must_use]
    pub fn for_copy(policy: CopyPolicy<'a>) -> Self {
        Self { copy: Some(policy) }
    } // End of fn for_copy.
} // End of impl WindowsShadowCopies.

impl ShadowCopySource for WindowsShadowCopies<'_> {
    fn list(&self, cancel: &CancelToken) -> Result<Vec<ShadowCopy>, OsError> {
        let _apartment: ComApartment = ComApartment::enter().map_err(list_error)?;
        let backup: BackupComponents = BackupComponents::create().map_err(list_error)?;

        backup.prepare().map_err(list_error)?;

        let snapshots: IVssEnumObject = backup.query_snapshots().map_err(list_error)?;

        collect_snapshots(&snapshots, cancel)
    } // End of fn list.

    fn copy_out(
        &self,
        shadow: &ShadowCopy,
        relative_path: &WideText,
        destination: &Path,
        cancel: &CancelToken,
    ) -> Result<u64, OsError> {
        let Some(policy) = self.copy else {
            return Err(copy_error(destination, OsErrorKind::AccessDenied));
        }; // End of let-else policy.
        let source: PathBuf = snapshot_file_path(shadow, relative_path, destination)?;

        confirm_snapshot(shadow, destination)?;

        let mut input: File = open_snapshot_source(shadow, &source, destination, policy.caller)?;
        let allows =
            |final_destination: &Path| policy.destination.allows(shadow, final_destination);

        copy_new_file(&mut input, destination, &allows, cancel)
    } // End of fn copy_out.
} // End of impl ShadowCopySource for WindowsShadowCopies.

/// Reads every snapshot from the enumerator.
fn collect_snapshots(
    snapshots: &IVssEnumObject,
    cancel: &CancelToken,
) -> Result<Vec<ShadowCopy>, OsError> {
    let mut found: Vec<ShadowCopy> = Vec::new();

    loop {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::new(
                OsOperation::ListShadowCopies,
                OsTarget::System,
                OsErrorKind::Cancelled,
            ));
        } // End of if is_cancelled.

        let mut item = [VSS_OBJECT_PROP::default()];
        let mut fetched: u32 = 0;
        // SAFETY: `item` holds one writable element and `fetched` is a valid out-pointer.
        unsafe { snapshots.Next(&mut item, &raw mut fetched) }.map_err(list_error)?;

        let is_done = fetched == 0;

        if is_done {
            break;
        } // End of if is_done.

        let [mut prop] = item;
        let is_snapshot = prop.Type == VSS_OBJECT_SNAPSHOT;

        if is_snapshot {
            // SAFETY: `Type` says the union holds a snapshot.
            let snapshot: &mut VSS_SNAPSHOT_PROP = unsafe { &mut prop.Obj.Snap };

            found.push(take_snapshot(snapshot));
        } // End of if is_snapshot.
    } // End of loop next.

    Ok(found)
} // End of fn collect_snapshots.

/// A listing error; access denied means the caller is not elevated.
fn list_error(error: windows::core::Error) -> OsError {
    let is_access_denied = error.code().0 == E_ACCESSDENIED;

    if is_access_denied {
        OsError::new(
            OsOperation::ListShadowCopies,
            OsTarget::System,
            OsErrorKind::NeedsElevation,
        )
        .with_code(E_ACCESSDENIED)
    } else {
        from_windows(OsOperation::ListShadowCopies, OsTarget::System, &error)
    } // End of if is_access_denied.
} // End of fn list_error.

/// Confirms the snapshot still exists with the same device object.
fn confirm_snapshot(shadow: &ShadowCopy, destination: &Path) -> Result<(), OsError> {
    let to_error = |error: windows::core::Error| copy_error_windows(destination, &error);
    let id_text: String = shadow.id.to_string_lossy();
    let trimmed: &str = id_text.trim_start_matches('{').trim_end_matches('}');
    let id: GUID = GUID::try_from(trimmed).map_err(to_error)?;
    let _apartment: ComApartment = ComApartment::enter().map_err(to_error)?;
    let backup: BackupComponents = BackupComponents::create().map_err(to_error)?;

    backup.prepare().map_err(to_error)?;

    let current: ShadowCopy = backup.snapshot(id).map_err(to_error)?;
    let is_same_device = current.device.eq_ignore_case(&shadow.device);

    if is_same_device {
        Ok(())
    } else {
        Err(copy_error(destination, OsErrorKind::NotFound))
    } // End of if is_same_device.
} // End of fn confirm_snapshot.

/// `<device>\<relative path>` after both parts are checked.
///
/// # Errors
///
/// [`OsError`] (`CopyFromShadowCopy`, `InvalidData`) for a device that is not a
/// `\\?\GLOBALROOT\Device\` object or a relative path with an empty, `.` or `..` part, a drive,
/// a stream name or a leading separator.
pub fn snapshot_file_path(
    shadow: &ShadowCopy,
    relative_path: &WideText,
    destination: &Path,
) -> Result<PathBuf, OsError> {
    let is_device_valid = is_snapshot_device(&shadow.device);
    let is_relative_valid = is_safe_relative_path(relative_path.units());

    if !is_device_valid || !is_relative_valid {
        return Err(copy_error(destination, OsErrorKind::InvalidData));
    } // End of if not valid.

    let mut units: Vec<u16> = shadow.device.units().to_vec();

    units.push(u16::from(b'\\'));
    units.extend_from_slice(relative_path.units());
    Ok(PathBuf::from(OsString::from_wide(&units)))
} // End of fn snapshot_file_path.

/// True for `\\?\GLOBALROOT\Device\<name>` with one name part.
#[must_use]
pub fn is_snapshot_device(device: &WideText) -> bool {
    let Some(text) = device.to_string_exact() else {
        return false;
    }; // End of let-else text.
    let Some(name) = text.strip_prefix(DEVICE_PREFIX) else {
        return false;
    }; // End of let-else name.
    let has_name = !name.is_empty();
    let is_single_part = !name.contains(['\\', '/']);

    has_name && is_single_part
} // End of fn is_snapshot_device.

/// True for a volume-relative path whose parts are all plain names.
#[must_use]
pub fn is_safe_relative_path(units: &[u16]) -> bool {
    let has_text = !units.is_empty();
    let has_forbidden_unit = units.iter().any(|unit| is_forbidden_unit(*unit));
    let has_bad_part = units.split(|unit| is_separator(*unit)).any(is_bad_part);

    has_text && !has_forbidden_unit && !has_bad_part
} // End of fn is_safe_relative_path.

/// NUL and `:` (a drive or a stream) never appear in a relative path.
fn is_forbidden_unit(unit: u16) -> bool {
    unit == 0 || unit == u16::from(b':')
} // End of fn is_forbidden_unit.

/// A path separator.
fn is_separator(unit: u16) -> bool {
    unit == u16::from(b'\\') || unit == u16::from(b'/')
} // End of fn is_separator.

/// An empty, `.` or `..` part.
fn is_bad_part(part: &[u16]) -> bool {
    let dot: u16 = u16::from(b'.');

    part.is_empty() || part == [dot] || part == [dot, dot]
} // End of fn is_bad_part.

/// Opens the snapshot file and confirms it is still inside the snapshot (no junction led out of
/// it) and that `caller` may read it.
///
/// # Errors
///
/// [`OsError`] (`CopyFromShadowCopy`): the open error; `ReparseNotFollowed` when the final path
/// left the snapshot device; `AccessDenied` when the caller may not read the file.
pub fn open_snapshot_source(
    shadow: &ShadowCopy,
    source: &Path,
    destination: &Path,
    caller: &CallerToken,
) -> Result<File, OsError> {
    let input: File = open_source(source, destination)?;
    let final_nt: PathBuf = nt_path_of(&input, source)?;
    let is_inside = is_inside_snapshot(&final_nt, &shadow.device);

    if !is_inside {
        return Err(copy_error(destination, OsErrorKind::ReparseNotFollowed));
    } // End of if not is_inside.

    let can_read: bool = caller.can_read(&input, source)?;

    if !can_read {
        return Err(copy_error(destination, OsErrorKind::AccessDenied));
    } // End of if not can_read.

    Ok(input)
} // End of fn open_snapshot_source.

/// Copies `input` to the new file `destination`; returns the bytes copied. The destination
/// folder is held by handle with no reparse point in its path, `allows` is asked about its final
/// path right before the file is created relative to that handle, and a partial file left by a
/// failure or a cancellation is deleted through its own handle.
///
/// # Errors
///
/// [`OsError`] (`CopyFromShadowCopy`) when the destination has no folder or file name, the
/// folder is or passes through a reparse point, `allows` refuses (`AccessDenied`), the file
/// already exists or cannot be written, or `cancel` fires (`Cancelled`).
pub fn copy_new_file(
    input: &mut File,
    destination: &Path,
    allows: &dyn Fn(&Path) -> bool,
    cancel: &CancelToken,
) -> Result<u64, OsError> {
    let (Some(folder_path), Some(name)) = (destination.parent(), destination.file_name()) else {
        return Err(copy_error(destination, OsErrorKind::InvalidData));
    }; // End of let-else folder_path and name.
    let folder: HeldFolder = HeldFolder::open(folder_path, OsOperation::CopyFromShadowCopy)?;
    let final_destination: PathBuf = folder.final_path().join(name);
    let is_allowed = allows(&final_destination);

    if !is_allowed {
        return Err(copy_error(destination, OsErrorKind::AccessDenied));
    } // End of if not is_allowed.

    let mut output: NewFile = folder.create_new_file(name)?;
    let copied: Result<u64, OsError> = copy_stream(input, output.file_mut(), destination, cancel);

    match copied {
        Ok(bytes) => {
            output.keep();
            Ok(bytes)
        }
        Err(error) => {
            discard_partial(output);
            Err(error)
        }
    } // End of match copied.
} // End of fn copy_new_file.

/// Deletes a partial file through its handle. Its error is not reported because the copy error
/// is the one that matters; the file is Candor's own new file either way.
fn discard_partial(output: NewFile) {
    let _discarded: windows::core::Result<()> = output.discard();
} // End of fn discard_partial.

/// Opens the snapshot file for reading, refusing a final reparse point.
fn open_source(source: &Path, destination: &Path) -> Result<File, OsError> {
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(source)
        .map_err(|error| io_error(destination, &error))?;
    let attributes: u32 = file
        .metadata()
        .map_err(|error| io_error(destination, &error))?
        .file_attributes();
    let is_reparse = attributes & FileAttributes::REPARSE_POINT != 0;
    let is_directory = attributes & FileAttributes::DIRECTORY != 0;

    if is_reparse || is_directory {
        return Err(copy_error(destination, OsErrorKind::ReparseNotFollowed));
    } // End of if reparse or directory.

    Ok(file)
} // End of fn open_source.

/// Copies in chunks, checking cancellation between them, then syncs the destination.
fn copy_stream(
    input: &mut File,
    output: &mut File,
    destination: &Path,
    cancel: &CancelToken,
) -> Result<u64, OsError> {
    let mut buffer: Vec<u8> = vec![0; COPY_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(copy_error(destination, OsErrorKind::Cancelled));
        } // End of if is_cancelled.

        let read: usize = match input.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_error(destination, &error)),
        }; // End of match read.
        let is_end = read == 0;

        if is_end {
            break;
        } // End of if is_end.

        let chunk: &[u8] = buffer.get(..read).unwrap_or_default();

        output
            .write_all(chunk)
            .map_err(|error| io_error(destination, &error))?;
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    } // End of loop copy.

    output
        .sync_all()
        .map_err(|error| io_error(destination, &error))?;
    Ok(total)
} // End of fn copy_stream.

/// A copy error of `kind` at `destination`.
fn copy_error(destination: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(
        OsOperation::CopyFromShadowCopy,
        OsTarget::Path(destination.to_path_buf()),
        kind,
    )
} // End of fn copy_error.

/// A copy error from a `windows` error.
fn copy_error_windows(destination: &Path, error: &windows::core::Error) -> OsError {
    from_windows(
        OsOperation::CopyFromShadowCopy,
        OsTarget::Path(destination.to_path_buf()),
        error,
    )
} // End of fn copy_error_windows.

/// A copy error from an I/O error, keeping its OS code.
fn io_error(destination: &Path, error: &std::io::Error) -> OsError {
    let kind: OsErrorKind = match error.kind() {
        ErrorKind::NotFound => OsErrorKind::NotFound,
        ErrorKind::PermissionDenied => OsErrorKind::AccessDenied,
        _ => OsErrorKind::Other,
    }; // End of match kind.
    let base: OsError = copy_error(destination, kind);

    match error.raw_os_error() {
        Some(code) => base.with_code(code),
        None => base,
    } // End of match raw_os_error.
} // End of fn io_error.

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn shadow(device: &str) -> ShadowCopy {
        ShadowCopy {
            id: WideText::from("00000000-0000-0000-0000-000000000001"),
            device: WideText::from(device),
            original_volume: WideText::from(r"\\?\Volume{00000000-0000-0000-0000-000000000002}\"),
            created_at: FileTime(1),
        }
    }

    fn allow_all(_final_destination: &Path) -> bool {
        true
    }

    fn sandbox(name: &str) -> Option<candor_testkit::Sandbox> {
        match candor_testkit::Sandbox::new(name) {
            Ok(created) => Some(created),
            Err(candor_testkit::SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                None
            }
            Err(other) => panic!("sandbox: {other}"),
        }
    }

    #[test]
    fn relative_paths_with_escapes_are_refused() {
        for good in [r"Users\me\a.txt", "a.txt", "dir/file.bin"] {
            assert!(is_safe_relative_path(&wide(good)), "{good}");
        }
        for bad in [
            "",
            r"\Users\a.txt",
            r"..\Windows\x",
            r"Users\..\..\x",
            r"Users\.\x",
            r"C:\x",
            r"a.txt:stream",
            r"Users\\a.txt",
            "a\u{0}b",
        ] {
            assert!(!is_safe_relative_path(&wide(bad)), "{bad:?}");
        }
    }

    #[test]
    fn only_globalroot_devices_are_snapshot_devices() {
        let good = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3";

        assert!(is_snapshot_device(&WideText::from(good)));
        for bad in [
            r"C:\",
            r"\\?\GLOBALROOT\Device\",
            r"\\host\C$",
            r"\\?\GLOBALROOT\Device\A\B",
        ] {
            assert!(!is_snapshot_device(&WideText::from(bad)), "{bad}");
        }

        let path = snapshot_file_path(
            &shadow(good),
            &WideText::from(r"Users\a.txt"),
            Path::new(r"E:\out.txt"),
        )
        .unwrap();

        assert_eq!(path, PathBuf::from(format!(r"{good}\Users\a.txt")));
        assert!(snapshot_file_path(&shadow(r"C:\"), &WideText::from("a"), Path::new("x")).is_err());
    }

    #[test]
    fn copy_creates_a_new_file_with_the_same_bytes() {
        let Some(sandbox) = sandbox("shadow-copy-new") else {
            return;
        };
        let source = sandbox.path().join("source.bin");
        let destination = sandbox.path().join("out.bin");
        let content: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();

        std::fs::write(&source, &content).unwrap();

        let mut input = open_source(&source, &destination).unwrap();
        let copied =
            copy_new_file(&mut input, &destination, &allow_all, &CancelToken::new()).unwrap();

        assert_eq!(copied, content.len() as u64);
        assert_eq!(std::fs::read(&destination).unwrap(), content);
    }

    #[test]
    fn copy_never_overwrites_an_existing_file() {
        let Some(sandbox) = sandbox("shadow-copy-exists") else {
            return;
        };
        let source = sandbox.path().join("source.bin");
        let destination = sandbox.path().join("taken.bin");

        std::fs::write(&source, b"new").unwrap();
        std::fs::write(&destination, b"keep me").unwrap();

        let mut input = open_source(&source, &destination).unwrap();

        assert!(copy_new_file(&mut input, &destination, &allow_all, &CancelToken::new()).is_err());
        assert_eq!(std::fs::read(&destination).unwrap(), b"keep me");
    }

    #[test]
    fn a_cancelled_copy_leaves_no_partial_file() {
        let Some(sandbox) = sandbox("shadow-copy-cancel") else {
            return;
        };
        let source = sandbox.path().join("source.bin");
        let destination = sandbox.path().join("partial.bin");
        let cancel = CancelToken::new();

        std::fs::write(&source, vec![1u8; 4096]).unwrap();
        cancel.cancel();

        let mut input = open_source(&source, &destination).unwrap();
        let error = copy_new_file(&mut input, &destination, &allow_all, &cancel).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::Cancelled);
        assert!(!destination.exists());
    }

    #[test]
    fn a_destination_the_check_refuses_is_never_created() {
        let Some(sandbox) = sandbox("shadow-copy-refused") else {
            return;
        };
        let source = sandbox.path().join("source.bin");
        let destination = sandbox.path().join("refused.bin");
        let refuse_all = |_: &Path| false;

        std::fs::write(&source, b"data").unwrap();

        let mut input = open_source(&source, &destination).unwrap();
        let error =
            copy_new_file(&mut input, &destination, &refuse_all, &CancelToken::new()).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::AccessDenied);
        assert!(!destination.exists());
    }

    #[test]
    fn the_check_sees_the_final_path_of_the_destination() {
        let Some(sandbox) = sandbox("shadow-copy-final") else {
            return;
        };
        let source = sandbox.path().join("source.bin");
        let destination = sandbox.path().join("out.bin");
        let seen = std::cell::RefCell::new(PathBuf::new());
        let record = |final_destination: &Path| {
            seen.replace(final_destination.to_path_buf());
            true
        };

        std::fs::write(&source, b"data").unwrap();

        let mut input = open_source(&source, &destination).unwrap();

        copy_new_file(&mut input, &destination, &record, &CancelToken::new()).unwrap();

        let final_text = seen.borrow().to_string_lossy().to_lowercase();

        assert!(final_text.starts_with(r"\\?\"), "{final_text}");
        assert!(final_text.ends_with(r"\out.bin"), "{final_text}");
    }

    #[test]
    fn a_junction_parent_destination_is_refused_and_nothing_is_written() {
        let Some(sandbox) = sandbox("shadow-copy-junction") else {
            return;
        };
        let source = sandbox.path().join("source.bin");
        let real = sandbox.path().join("real");
        let link = sandbox.path().join("link");

        std::fs::write(&source, b"data").unwrap();
        std::fs::create_dir(&real).unwrap();
        candor_testkit::windows_fixtures::create_junction(&sandbox, &link, &real).unwrap();

        let destination = link.join("out.bin");
        let mut input = open_source(&source, &destination).unwrap();
        let error =
            copy_new_file(&mut input, &destination, &allow_all, &CancelToken::new()).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::ReparseNotFollowed);
        assert!(!real.join("out.bin").exists());
    }

    #[test]
    fn a_copy_without_a_policy_is_refused() {
        let destination = Path::new(r"D:\out.bin");
        let error = WindowsShadowCopies::new()
            .copy_out(
                &shadow(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1"),
                &WideText::from("a.txt"),
                destination,
                &CancelToken::new(),
            )
            .unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::AccessDenied);
    }

    #[test]
    fn a_guid_round_trips_through_its_text() {
        let id = GUID::from_values(
            0x0123_4567,
            0x89AB,
            0xCDEF,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
        );
        let text = guid_text(&id);

        assert_eq!(text, "01234567-89AB-CDEF-0123-456789ABCDEF");
        assert_eq!(GUID::try_from(text.as_str()).unwrap(), id);
    }

    /// VM only: needs administrator rights and at least one shadow copy. Lists, never creates.
    #[test]
    #[ignore = "admin-only: runs in the elevated VM job"]
    fn lists_shadow_copies_on_an_elevated_vm() {
        let snapshots = WindowsShadowCopies::new()
            .list(&CancelToken::new())
            .unwrap();

        for snapshot in &snapshots {
            assert!(is_snapshot_device(&snapshot.device), "{}", snapshot.device);
        }
    }

    /// The vtable declares slots up to `Query` (index 40 after `IUnknown`).
    #[test]
    fn vtable_layout_reaches_query_at_slot_43() {
        let query_offset = std::mem::offset_of!(BackupComponentsVtbl, query);

        assert_eq!(query_offset, 43 * std::mem::size_of::<usize>());
        assert_eq!(
            std::mem::offset_of!(BackupComponentsVtbl, set_context),
            35 * std::mem::size_of::<usize>()
        );
    }
}
