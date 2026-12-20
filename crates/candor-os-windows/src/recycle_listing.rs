//! `RecycleBinReader`: the `$Recycle.Bin\<SID>` folders of every fixed drive, the user's own
//! `$I`/`$R` pairs, and restore through the shell's `undelete` verb (part H.2.1, no admin).
//!
//! Listing reads only: each `$I` record is read up to [`MAX_RECYCLE_INFO_FILE_BYTES`] (a longer
//! one is reported, not read), its `$R` partner is only probed (never opened or followed when it
//! is a link). Another user's SID folder is listed as `NeedsElevation` and never read. Every
//! per-folder or per-file failure is kept in the listing's issues.
//!
//! Restoring never writes a file itself: it re-reads the `$I` record and checks it still holds
//! the original path and deletion time the caller confirmed, refuses when anything already has
//! the original name, finds the bin item whose parsing name is the entry's `$R` path, and runs
//! that item's `undelete` verb, so the Recycle Bin puts it back the way Explorer would (the
//! shell may still show its own conflict dialog).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use candor_os::recovery::MAX_RECYCLE_INFO_FILE_BYTES;
use candor_os::{
    CancelToken, FileTime, OsError, OsErrorKind, OsOperation, OsTarget, RecycleBinEntry,
    RecycleBinFolder, RecycleBinListing, RecycleBinReader, RecycleDataKind, RecycleFolderAccess,
    WideText,
};
use windows::Win32::Foundation::{HWND, S_OK};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows::Win32::System::Com::IBindCtx;
use windows::Win32::UI::Shell::Common::{ITEMIDLIST, STRRET};
use windows::Win32::UI::Shell::{
    CMF_NORMAL, CMINVOKECOMMANDINFO, FOLDERID_RecycleBinFolder, IContextMenu, IEnumIDList, ILFree,
    IShellFolder, KF_FLAG_DEFAULT, SHBindToObject, SHCONTF_FOLDERS, SHCONTF_INCLUDEHIDDEN,
    SHCONTF_NONFOLDERS, SHGDN_FORPARSING, SHGetKnownFolderIDList, StrRetToStrW,
};
use windows::Win32::UI::WindowsAndMessaging::{CreatePopupMenu, DestroyMenu, HMENU, SW_SHOWNORMAL};
use windows::core::{PCSTR, PCWSTR, PWSTR};

use crate::com::{CoTaskString, ComApartment};
use crate::error::from_windows;
use crate::wide::to_wide_nul;

/// The Recycle Bin's folder on every drive root.
const RECYCLE_FOLDER: &str = "$Recycle.Bin";

/// `GetDriveTypeW`: fixed disk.
const DRIVE_FIXED: u32 = 3;

/// UTF-16 `$`.
const DOLLAR: u16 = 0x24;

/// UTF-16 `I` (the `$I` info record prefix).
const INFO_LETTER: u16 = 0x49;

/// UTF-16 `R` (the `$R` data partner prefix).
const DATA_LETTER: u16 = 0x52;

/// `ERROR_FILE_EXISTS`: something already has the original name.
const ERROR_FILE_EXISTS: i32 = 80;

/// `$I` layout: the version field, the deletion time and the start of the path.
const INFO_VERSION_OFFSET: usize = 0;
/// `$I` deletion time (FILETIME).
const INFO_DELETED_AT_OFFSET: usize = 16;
/// `$I` version 1 path start (a fixed 260-unit field).
const INFO_V1_PATH_OFFSET: usize = 24;
/// `$I` version 1 path field length in UTF-16 units.
const INFO_V1_PATH_UNITS: usize = 260;
/// `$I` version 2 path length field (UTF-16 units, terminating NUL included).
const INFO_V2_LENGTH_OFFSET: usize = 24;
/// `$I` version 2 path start.
const INFO_V2_PATH_OFFSET: usize = 28;

/// The shell's verb that restores a Recycle Bin item to its original place.
const UNDELETE_VERB: &[u8] = b"undelete\0";

/// The first and last command ids given to the item's context menu.
const FIRST_COMMAND_ID: u32 = 1;
/// The last command id.
const LAST_COMMAND_ID: u32 = 0x7FFF;

/// Reads the Recycle Bin's own folders and restores through the shell (no admin).
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRecycleBinReader;

impl WindowsRecycleBinReader {
    /// A reader.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsRecycleBinReader.

impl RecycleBinReader for WindowsRecycleBinReader {
    fn list(&self, cancel: &CancelToken) -> Result<RecycleBinListing, OsError> {
        let sid: OsString = OsString::from(crate::token::current_user_sid_string()?);
        let roots: Vec<PathBuf> = fixed_drive_roots();
        let mut listing = RecycleBinListing::default();
        let mut failed_drives: usize = 0;

        for root in &roots {
            check_cancel(cancel)?;

            let listed: Result<(), OsError> = list_drive(root, &sid, cancel, &mut listing);

            if let Err(error) = listed {
                check_cancel(cancel)?;
                failed_drives = failed_drives.saturating_add(1);
                listing.issues.push(error);
            } // End of if let Err listed.
        } // End of for root.

        let is_total_failure = !roots.is_empty() && failed_drives == roots.len();

        if is_total_failure {
            Err(list_error(OsTarget::System, OsErrorKind::Other))
        } else {
            Ok(listing)
        } // End of if is_total_failure.
    } // End of fn list.

    fn undelete(
        &self,
        entry: &RecycleBinEntry,
        original_path: &Path,
        deleted_at: FileTime,
    ) -> Result<(), OsError> {
        let target: OsTarget = OsTarget::Path(original_path.to_path_buf());

        check_entry_matches(entry, original_path, deleted_at, &target)?;
        check_original_name_free(original_path, &target)?;

        let data_path: &Path = entry
            .data_path
            .as_deref()
            .ok_or_else(|| restore_error(&target, OsErrorKind::NotFound))?;
        let is_partner = is_data_partner(&entry.info_path, data_path);

        if !is_partner {
            return Err(restore_error(&target, OsErrorKind::NotFound));
        } // End of if not is_partner.

        undelete_through_shell(data_path, &target)
    } // End of fn undelete.
} // End of impl RecycleBinReader for WindowsRecycleBinReader.

/// Lists one drive's `$Recycle.Bin` into `listing`: every SID folder, and the `$I`/`$R` pairs
/// of `current_sid`'s folder. A drive without a Recycle Bin folder adds nothing.
///
/// # Errors
///
/// [`OsError`] with operation `ListRecycleBin` when the Recycle Bin folder exists but cannot be
/// listed, or `Cancelled`.
pub fn list_drive(
    root: &Path,
    current_sid: &OsStr,
    cancel: &CancelToken,
    listing: &mut RecycleBinListing,
) -> Result<(), OsError> {
    let bin: PathBuf = root.join(RECYCLE_FOLDER);
    let entries: std::fs::ReadDir = match std::fs::read_dir(&bin) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_list_error(&bin, error)),
    }; // End of match read_dir.

    for entry in entries {
        check_cancel(cancel)?;

        match entry {
            Ok(entry) => add_sid_folder(root, &entry, current_sid, cancel, listing)?,
            Err(error) => listing.issues.push(io_list_error(&bin, error)),
        } // End of match entry.
    } // End of for entry.

    Ok(())
} // End of fn list_drive.

/// Adds one SID folder: read when it is the current user's, `NeedsElevation` otherwise.
fn add_sid_folder(
    root: &Path,
    entry: &std::fs::DirEntry,
    current_sid: &OsStr,
    cancel: &CancelToken,
    listing: &mut RecycleBinListing,
) -> Result<(), OsError> {
    let path: PathBuf = entry.path();
    let Ok(file_type) = entry.file_type() else {
        listing
            .issues
            .push(list_error(OsTarget::Path(path), OsErrorKind::Other));
        return Ok(());
    }; // End of let-else file_type.

    if file_type.is_symlink() {
        listing.issues.push(list_error(
            OsTarget::Path(path),
            OsErrorKind::ReparseNotFollowed,
        ));
        return Ok(());
    } // End of if is_symlink.

    if !file_type.is_dir() {
        return Ok(());
    } // End of if not is_dir.

    let name: OsString = entry.file_name();
    let is_current_user = name.eq_ignore_ascii_case(current_sid);
    let access: RecycleFolderAccess = if is_current_user {
        read_sid_folder(root, &path, &name, cancel, listing)?
    } else {
        RecycleFolderAccess::NeedsElevation
    }; // End of if is_current_user.

    listing.folders.push(RecycleBinFolder {
        drive_root: root.to_path_buf(),
        sid: wide_of(&name),
        is_current_user,
        access,
    });
    Ok(())
} // End of fn add_sid_folder.

/// Reads the `$I` records of the user's own SID folder; the access it turned out to have.
fn read_sid_folder(
    root: &Path,
    folder: &Path,
    sid: &OsStr,
    cancel: &CancelToken,
    listing: &mut RecycleBinListing,
) -> Result<RecycleFolderAccess, OsError> {
    let entries: std::fs::ReadDir = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) => return unread_folder_access(folder, error, listing),
    }; // End of match read_dir.

    for entry in entries {
        check_cancel(cancel)?;

        match entry {
            Ok(entry) => add_info_record(root, sid, &entry, listing),
            Err(error) => listing.issues.push(io_list_error(folder, error)),
        } // End of match entry.
    } // End of for entry.

    Ok(RecycleFolderAccess::Readable)
} // End of fn read_sid_folder.

/// The access of the user's own SID folder that could not be listed: access denied is reported
/// as an issue and `NeedsElevation`; any other error is returned, so the drive is reported as
/// failed and the folder is never shown as readable.
fn unread_folder_access(
    folder: &Path,
    error: std::io::Error,
    listing: &mut RecycleBinListing,
) -> Result<RecycleFolderAccess, OsError> {
    let is_denied = error.kind() == std::io::ErrorKind::PermissionDenied;
    let reported: OsError = io_list_error(folder, error);

    if is_denied {
        listing.issues.push(reported);
        Ok(RecycleFolderAccess::NeedsElevation)
    } else {
        Err(reported)
    } // End of if is_denied.
} // End of fn unread_folder_access.

/// Adds the entry for one `$I` file (other names are skipped).
fn add_info_record(
    root: &Path,
    sid: &OsStr,
    entry: &std::fs::DirEntry,
    listing: &mut RecycleBinListing,
) {
    let name: OsString = entry.file_name();
    let is_regular_file = entry
        .file_type()
        .is_ok_and(|kind| kind.is_file() && !kind.is_symlink());
    let is_record = is_regular_file && is_info_name(&name);

    if !is_record {
        return;
    } // End of if not is_record.

    let info_path: PathBuf = entry.path();
    let info_bytes: Vec<u8> = match read_capped(&info_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            listing.issues.push(error);
            return;
        }
    }; // End of match read_capped.
    let data_path: PathBuf = info_path.with_file_name(data_name_of(&name));
    let data_kind: Option<RecycleDataKind> = probe_data_kind(&data_path, listing);

    listing.entries.push(RecycleBinEntry {
        drive_root: root.to_path_buf(),
        sid: wide_of(sid),
        info_path,
        info_bytes,
        data_path: data_kind.map(|_| data_path),
        data_kind,
    });
} // End of fn add_info_record.

/// True for a `$I...` name.
fn is_info_name(name: &OsStr) -> bool {
    let units: Vec<u16> = name.encode_wide().take(2).collect();

    units == [DOLLAR, INFO_LETTER]
} // End of fn is_info_name.

/// True when `data_path` is the `$R` partner of `info_path`: the same folder and the `$I`
/// name with `R` in place of `I`, compared unit for unit. An entry whose public fields were
/// changed to pair a record with another item is refused rather than restored.
#[must_use]
pub fn is_data_partner(info_path: &Path, data_path: &Path) -> bool {
    let Some(info_name) = info_path.file_name() else {
        return false;
    }; // End of let-else info_name.
    let is_info = is_info_name(info_name);
    let expected: PathBuf = info_path.with_file_name(data_name_of(info_name));
    let expected_units: Vec<u16> = expected.as_os_str().encode_wide().collect();
    let data_units: Vec<u16> = data_path.as_os_str().encode_wide().collect();

    is_info && expected_units == data_units
} // End of fn is_data_partner.

/// The `$R` partner's name of a `$I` name (same suffix, UTF-16 kept exactly).
fn data_name_of(info_name: &OsStr) -> OsString {
    let mut units: Vec<u16> = info_name.encode_wide().collect();

    if let Some(letter) = units.get_mut(1) {
        *letter = DATA_LETTER;
    } // End of if let Some letter.

    OsString::from_wide(&units)
} // End of fn data_name_of.

/// Reads a `$I` file, refusing one longer than [`MAX_RECYCLE_INFO_FILE_BYTES`] (a record is
/// never more than a few hundred bytes; a longer one is damaged or not a record).
fn read_capped(path: &Path) -> Result<Vec<u8>, OsError> {
    let limit: u64 = u64::try_from(MAX_RECYCLE_INFO_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let file: File = File::open(path).map_err(|error| io_list_error(path, error))?;
    let mut bytes: Vec<u8> = Vec::new();

    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| io_list_error(path, error))?;

    let is_too_long = bytes.len() > MAX_RECYCLE_INFO_FILE_BYTES;

    if is_too_long {
        Err(list_error(
            OsTarget::Path(path.to_path_buf()),
            OsErrorKind::InvalidData,
        ))
    } else {
        Ok(bytes)
    } // End of if is_too_long.
} // End of fn read_capped.

/// The `$R` partner's kind without following it; `None` when it is missing (an orphan `$I`).
fn probe_data_kind(data_path: &Path, listing: &mut RecycleBinListing) -> Option<RecycleDataKind> {
    match std::fs::symlink_metadata(data_path) {
        Ok(metadata) if metadata.is_dir() => Some(RecycleDataKind::Directory),
        Ok(_) => Some(RecycleDataKind::File),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            listing.issues.push(io_list_error(data_path, error));
            None
        }
    } // End of match symlink_metadata.
} // End of fn probe_data_kind.

/// The roots (`X:\`) of every fixed drive.
fn fixed_drive_roots() -> Vec<PathBuf> {
    // SAFETY: GetLogicalDrives takes no arguments and only returns a bit mask.
    let mask: u32 = unsafe { GetLogicalDrives() };

    (b'A'..=b'Z')
        .zip(0_u32..)
        .filter(|(_, bit)| mask & (1_u32 << bit) != 0)
        .map(|(letter, _)| PathBuf::from(format!(r"{}:\", char::from(letter))))
        .filter(|root| is_fixed_drive(root))
        .collect()
} // End of fn fixed_drive_roots.

/// True when `root` is a fixed disk (never removable, network, optical or RAM).
fn is_fixed_drive(root: &Path) -> bool {
    let wide: Vec<u16> = to_wide_nul(root.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 root path that outlives the call.
    let kind: u32 = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };

    kind == DRIVE_FIXED
} // End of fn is_fixed_drive.

/// Re-reads the `$I` record and checks it is unchanged and holds `original_path` and
/// `deleted_at` (the item the user confirmed).
fn check_entry_matches(
    entry: &RecycleBinEntry,
    original_path: &Path,
    deleted_at: FileTime,
    target: &OsTarget,
) -> Result<(), OsError> {
    let current: Vec<u8> =
        read_capped(&entry.info_path).map_err(|error| restore_error(target, error.kind()))?;
    let is_unchanged = current == entry.info_bytes;
    let wanted: Vec<u16> = original_path.as_os_str().encode_wide().collect();
    let recorded: Option<(Vec<u16>, u64)> = info_path_and_time(&current);
    let is_same_item = recorded.is_some_and(|(path, time)| path == wanted && time == deleted_at.0);

    if is_unchanged && is_same_item {
        Ok(())
    } else {
        Err(restore_error(target, OsErrorKind::NotFound))
    } // End of if is_unchanged.
} // End of fn check_entry_matches.

/// The original path (UTF-16, no terminating NUL) and deletion time of a `$I` record of
/// version 1 or 2; `None` for anything else.
fn info_path_and_time(bytes: &[u8]) -> Option<(Vec<u16>, u64)> {
    let version: u64 = read_u64_le(bytes, INFO_VERSION_OFFSET)?;
    let deleted_at: u64 = read_u64_le(bytes, INFO_DELETED_AT_OFFSET)?;
    let path_units: Vec<u16> = match version {
        1 => units_at(bytes, INFO_V1_PATH_OFFSET, INFO_V1_PATH_UNITS)?,
        2 => {
            let length: u32 = read_u32_le(bytes, INFO_V2_LENGTH_OFFSET)?;

            units_at(bytes, INFO_V2_PATH_OFFSET, usize::try_from(length).ok()?)?
        }
        _ => return None,
    }; // End of match version.
    let path: Vec<u16> = path_units
        .into_iter()
        .take_while(|unit| *unit != 0)
        .collect();

    Some((path, deleted_at))
} // End of fn info_path_and_time.

/// `count` UTF-16 units at byte `offset`.
fn units_at(bytes: &[u8], offset: usize, count: usize) -> Option<Vec<u16>> {
    let end: usize = count.checked_mul(2)?.checked_add(offset)?;
    let field: &[u8] = bytes.get(offset..end)?;
    let (pairs, _odd_byte): (&[[u8; 2]], &[u8]) = field.as_chunks::<2>();

    Some(pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect())
} // End of fn units_at.

/// The little-endian `u64` at `offset`.
fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end: usize = offset.checked_add(8)?;
    let array: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;

    Some(u64::from_le_bytes(array))
} // End of fn read_u64_le.

/// The little-endian `u32` at `offset`.
fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end: usize = offset.checked_add(4)?;
    let array: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;

    Some(u32::from_le_bytes(array))
} // End of fn read_u32_le.

/// Refuses when anything (a dangling link included) already has the original name: a restore
/// never replaces a file.
fn check_original_name_free(original_path: &Path, target: &OsTarget) -> Result<(), OsError> {
    match std::fs::symlink_metadata(original_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(restore_error(target, OsErrorKind::Other).with_code(ERROR_FILE_EXISTS)),
        Err(error) => Err(restore_error(target, OsErrorKind::Other).with_source(error)),
    } // End of match symlink_metadata.
} // End of fn check_original_name_free.

/// Finds the bin item whose parsing name is `data_path` and runs its `undelete` verb.
fn undelete_through_shell(data_path: &Path, target: &OsTarget) -> Result<(), OsError> {
    let shell_error = |error: windows::core::Error| {
        from_windows(OsOperation::RestoreFromRecycleBin, target.clone(), &error)
    };
    let _apartment: ComApartment = ComApartment::enter().map_err(shell_error)?;
    let bin: IShellFolder = recycle_bin_folder().map_err(shell_error)?;
    let item: OwnedItemId = find_item(&bin, data_path.as_os_str())
        .map_err(shell_error)?
        .ok_or_else(|| restore_error(target, OsErrorKind::NotFound))?;

    invoke_undelete(&bin, &item).map_err(shell_error)
} // End of fn undelete_through_shell.

/// The Recycle Bin's shell folder.
fn recycle_bin_folder() -> windows::core::Result<IShellFolder> {
    let flags: u32 = u32::try_from(KF_FLAG_DEFAULT.0).unwrap_or_default();
    let folder_id: windows::core::GUID = FOLDERID_RecycleBinFolder;
    // SAFETY: `folder_id` is a valid known-folder id that outlives the call and no token is
    // passed; the returned absolute PIDL is owned by the caller and freed with ILFree.
    let raw: *mut ITEMIDLIST =
        unsafe { SHGetKnownFolderIDList(&raw const folder_id, flags, None) }?;
    // SAFETY: `raw` was just allocated by the shell for this caller and nothing else frees it.
    let pidl: OwnedItemId = unsafe { OwnedItemId::from_raw(raw) };
    // SAFETY: a null folder binds the absolute PIDL from the desktop; `pidl` outlives the call.
    unsafe { SHBindToObject(None::<&IShellFolder>, pidl.as_ptr(), None::<&IBindCtx>) }
} // End of fn recycle_bin_folder.

/// The child item of `bin` whose parsing name equals `wanted` (ASCII case ignored).
fn find_item(bin: &IShellFolder, wanted: &OsStr) -> windows::core::Result<Option<OwnedItemId>> {
    let flags: i32 = SHCONTF_FOLDERS.0 | SHCONTF_NONFOLDERS.0 | SHCONTF_INCLUDEHIDDEN.0;
    let mut items: Option<IEnumIDList> = None;
    // SAFETY: no owner window; `items` outlives the call and receives an owned interface.
    let hresult = unsafe {
        bin.EnumObjects(
            HWND::default(),
            u32::try_from(flags).unwrap_or_default(),
            &raw mut items,
        )
    };

    hresult.ok()?;

    let Some(items) = items else {
        return Ok(None);
    }; // End of let-else items.

    loop {
        let Some(item) = next_item(&items)? else {
            break Ok(None);
        }; // End of let-else item.
        let name: OsString = parsing_name(bin, &item)?;
        let is_wanted = name.eq_ignore_ascii_case(wanted);

        if is_wanted {
            break Ok(Some(item));
        } // End of if is_wanted.
    } // End of loop item.
} // End of fn find_item.

/// The next child item, `None` at the end.
fn next_item(items: &IEnumIDList) -> windows::core::Result<Option<OwnedItemId>> {
    let mut slot: [*mut ITEMIDLIST; 1] = [std::ptr::null_mut()];
    let mut fetched: u32 = 0;
    // SAFETY: `slot` has room for one PIDL and `fetched` outlives the call; a returned PIDL is
    // owned by the caller.
    let hresult = unsafe { items.Next(&mut slot, Some(&raw mut fetched)) };

    hresult.ok()?;

    let has_item = hresult == S_OK && fetched == 1 && !slot[0].is_null();

    if has_item {
        // SAFETY: the enumerator allocated this child PIDL for the caller; nothing else frees it.
        Ok(Some(unsafe { OwnedItemId::from_raw(slot[0]) }))
    } else {
        Ok(None)
    } // End of if has_item.
} // End of fn next_item.

/// A child item's parsing name (for a bin item, the `$R` path on its drive).
fn parsing_name(bin: &IShellFolder, item: &OwnedItemId) -> windows::core::Result<OsString> {
    let mut name: STRRET = STRRET::default();
    // SAFETY: `item` is a child PIDL of `bin`; `name` outlives the call.
    unsafe { bin.GetDisplayNameOf(item.as_ptr(), SHGDN_FORPARSING, &raw mut name) }?;

    let mut text: PWSTR = PWSTR::null();
    // SAFETY: `name` was filled by GetDisplayNameOf for `item`; the returned string is
    // allocated with CoTaskMemAlloc for the caller (and `name`'s own buffer is freed).
    unsafe { StrRetToStrW(&raw mut name, Some(item.as_ptr()), &raw mut text) }?;

    // SAFETY: `text` was just allocated by StrRetToStrW for this caller only.
    let owned: CoTaskString = unsafe { CoTaskString::new(text) };

    Ok(owned.to_os_string())
} // End of fn parsing_name.

/// Runs the item's `undelete` verb through its context menu.
fn invoke_undelete(bin: &IShellFolder, item: &OwnedItemId) -> windows::core::Result<()> {
    let children: [*const ITEMIDLIST; 1] = [item.as_ptr()];
    // SAFETY: `children` holds one valid child PIDL of `bin` for the call.
    let menu: IContextMenu = unsafe { bin.GetUIObjectOf(HWND::default(), &children, None) }?;
    let popup: OwnedMenu = OwnedMenu::create()?;
    // SAFETY: `popup` is a valid empty menu; the id range is valid; default flags.
    let queried = unsafe {
        menu.QueryContextMenu(
            popup.raw(),
            0,
            FIRST_COMMAND_ID,
            LAST_COMMAND_ID,
            CMF_NORMAL,
        )
    };

    queried.ok()?;

    let info = CMINVOKECOMMANDINFO {
        cbSize: u32::try_from(size_of::<CMINVOKECOMMANDINFO>()).unwrap_or(u32::MAX),
        lpVerb: PCSTR(UNDELETE_VERB.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    // SAFETY: `info` is fully initialized with cbSize set; the verb is a NUL-terminated static
    // ANSI string; no UI suppression, so a conflict still asks the user.
    unsafe { menu.InvokeCommand(&raw const info) }
} // End of fn invoke_undelete.

/// An item id list allocated by the shell for the caller; freed with `ILFree` on drop.
#[derive(Debug)]
struct OwnedItemId(*mut ITEMIDLIST);

impl OwnedItemId {
    /// Takes ownership of `raw`.
    ///
    /// # Safety
    ///
    /// `raw` must be null or a PIDL allocated by the shell for this caller that nothing else
    /// frees or uses after this value drops.
    unsafe fn from_raw(raw: *mut ITEMIDLIST) -> Self {
        Self(raw)
    } // End of fn from_raw.

    /// The PIDL, valid while `self` lives.
    fn as_ptr(&self) -> *const ITEMIDLIST {
        self.0.cast_const()
    } // End of fn as_ptr.
} // End of impl OwnedItemId.

impl Drop for OwnedItemId {
    fn drop(&mut self) {
        // SAFETY: the PIDL is owned only here (the `from_raw` contract); `drop` runs once;
        // ILFree accepts null.
        unsafe { ILFree(Some(self.as_ptr())) };
    } // End of fn drop.
} // End of impl Drop for OwnedItemId.

/// A popup menu for `QueryContextMenu`; destroyed on drop.
#[derive(Debug)]
struct OwnedMenu(HMENU);

impl OwnedMenu {
    /// Creates an empty popup menu.
    fn create() -> windows::core::Result<Self> {
        // SAFETY: CreatePopupMenu takes no arguments; the returned menu is destroyed in Drop.
        let menu: HMENU = unsafe { CreatePopupMenu() }?;

        Ok(Self(menu))
    } // End of fn create.

    /// The menu handle.
    fn raw(&self) -> HMENU {
        self.0
    } // End of fn raw.
} // End of impl OwnedMenu.

impl Drop for OwnedMenu {
    fn drop(&mut self) {
        // SAFETY: the menu was created by `create` and is destroyed once, here.
        let destroyed = unsafe { DestroyMenu(self.0) };

        // Drop cannot report an error; a menu that fails to be destroyed is freed with the
        // process.
        drop(destroyed);
    } // End of fn drop.
} // End of impl Drop for OwnedMenu.

/// The text of an OS string as UTF-16, exactly.
fn wide_of(text: &OsStr) -> WideText {
    WideText::from_units(text.encode_wide().collect())
} // End of fn wide_of.

/// Stops with `Cancelled` once `cancel` fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), OsError> {
    let is_cancelled = cancel.is_cancelled();

    if is_cancelled {
        Err(OsError::cancelled(
            OsOperation::ListRecycleBin,
            OsTarget::System,
        ))
    } else {
        Ok(())
    } // End of if is_cancelled.
} // End of fn check_cancel.

/// A `ListRecycleBin` error.
fn list_error(target: OsTarget, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::ListRecycleBin, target, kind)
} // End of fn list_error.

/// A `ListRecycleBin` error from an I/O failure on `path` (the Win32 code is kept).
fn io_list_error(path: &Path, error: std::io::Error) -> OsError {
    let kind: OsErrorKind = error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .map_or(OsErrorKind::Other, crate::error::kind_from_win32);

    list_error(OsTarget::Path(path.to_path_buf()), kind).with_source(error)
} // End of fn io_list_error.

/// A `RestoreFromRecycleBin` error.
fn restore_error(target: &OsTarget, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::RestoreFromRecycleBin, target.clone(), kind)
} // End of fn restore_error.

#[cfg(test)]
mod tests {
    use super::*;

    fn info_v2(path: &str, deleted_at: u64) -> Vec<u8> {
        let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2_u64.to_le_bytes());
        bytes.extend_from_slice(&1234_u64.to_le_bytes());
        bytes.extend_from_slice(&deleted_at.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(units.len()).unwrap().to_le_bytes());
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn info_v1(path: &str, deleted_at: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&1_u64.to_le_bytes());
        bytes.extend_from_slice(&1234_u64.to_le_bytes());
        bytes.extend_from_slice(&deleted_at.to_le_bytes());
        let mut units: Vec<u16> = path.encode_utf16().collect();
        units.resize(INFO_V1_PATH_UNITS, 0);
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn info_names_and_their_data_partners() {
        assert!(is_info_name(OsStr::new("$IAB12CD.txt")));
        assert!(!is_info_name(OsStr::new("$RAB12CD.txt")));
        assert!(!is_info_name(OsStr::new("desktop.ini")));
        assert!(!is_info_name(OsStr::new("$")));
        assert_eq!(data_name_of(OsStr::new("$IAB12CD.txt")), "$RAB12CD.txt");
    }

    #[test]
    fn version_1_and_2_records_give_their_path_and_time() {
        let v1 = info_path_and_time(&info_v1(r"C:\a\b.txt", 77)).unwrap();
        let v2 = info_path_and_time(&info_v2(r"C:\a\é.txt", 88)).unwrap();

        assert_eq!(v1, (r"C:\a\b.txt".encode_utf16().collect(), 77));
        assert_eq!(v2, (r"C:\a\é.txt".encode_utf16().collect(), 88));
        assert_eq!(info_path_and_time(&[0; 8]), None);
        assert_eq!(info_path_and_time(&info_v2("x", 1)[..30]), None);
        let mut unknown = info_v2("x", 1);
        unknown[0] = 3;
        assert_eq!(info_path_and_time(&unknown), None);
    }

    #[test]
    fn an_absurd_v2_length_is_refused_without_a_panic() {
        let mut bytes = info_v2("x", 1);
        bytes[24..28].copy_from_slice(&u32::MAX.to_le_bytes());

        assert_eq!(info_path_and_time(&bytes), None);
    }

    #[test]
    fn only_the_dollar_r_partner_of_the_record_is_its_data() {
        let info = Path::new(r"D:\$Recycle.Bin\S-1-5-21-1\$IAB12CD.txt");

        assert!(is_data_partner(
            info,
            Path::new(r"D:\$Recycle.Bin\S-1-5-21-1\$RAB12CD.txt")
        ));
        for other in [
            r"D:\$Recycle.Bin\S-1-5-21-1\$RZZ99ZZ.txt",
            r"D:\$Recycle.Bin\S-1-5-21-2\$RAB12CD.txt",
            r"D:\Users\me\Documents\taxes.pdf",
            r"D:\$Recycle.Bin\S-1-5-21-1\$IAB12CD.txt",
        ] {
            assert!(!is_data_partner(info, Path::new(other)), "{other}");
        }
        assert!(!is_data_partner(
            Path::new(r"D:\$Recycle.Bin\S-1-5-21-1\notes.txt"),
            Path::new(r"D:\$Recycle.Bin\S-1-5-21-1\notes.txt")
        ));
    }

    #[test]
    fn undelete_refuses_an_entry_whose_data_is_not_the_records_partner() {
        let sandbox = match candor_testkit::Sandbox::new("recycle-mismatched-entry") {
            Ok(created) => created,
            Err(candor_testkit::SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                return;
            }
            Err(other) => panic!("sandbox: {other}"),
        };
        let folder = sandbox.path().join("bin");
        let original = sandbox.path().join("restored.txt");
        let unrelated = sandbox.path().join("unrelated.txt");

        std::fs::create_dir(&folder).unwrap();
        std::fs::write(&unrelated, b"not confirmed").unwrap();

        let original_text = original.to_str().unwrap();
        let bytes = info_v2(original_text, 77);
        let info_path = folder.join("$IAB12CD.txt");

        std::fs::write(&info_path, &bytes).unwrap();

        let entry = RecycleBinEntry {
            drive_root: sandbox.path().to_path_buf(),
            sid: WideText::from("S-1-5-21-1"),
            info_path,
            info_bytes: bytes,
            data_path: Some(unrelated.clone()),
            data_kind: Some(candor_os::RecycleDataKind::File),
        };
        let error = WindowsRecycleBinReader::new()
            .undelete(&entry, &original, FileTime(77))
            .unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::NotFound);
        assert!(!original.exists());
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"not confirmed");
    }
}
