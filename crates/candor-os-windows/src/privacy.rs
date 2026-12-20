//! Windows implementations of the part G traits (PLAN.md "G. Privacy cleaning").
//!
//! - [`WindowsBrowserPageLauncher`]: finds the browser through its `App Paths` registry entry
//!   (read-only: HKCU, then HKLM native and 32-bit views) and starts it on its own clear-data
//!   page ([`candor_os::privacy::clear_data_url`]), arguments passed one by one, never through a
//!   shell. The browser must outlive the call, so it is started detached by a
//!   [`ProgramStarter`] rather than the waiting, job-bound OS-command runner.
//! - [`WindowsRecentListsCleaner`]: `SHAddToRecentDocs` with a null item, and
//!   `IApplicationDestinations::RemoveAllDestinations` for one app (pinned items stay).
//! - [`WindowsSecureOverwriter`]: identifies the path by handle without following a reparse
//!   point (refusing cloud placeholders, links, folders, hard-linked files and any path whose
//!   final form differs, such as one reached through a junction), refuses compressed, sparse,
//!   encrypted and offline files (the file system relocates or frees their clusters instead of
//!   writing over them, so the old bytes would stay on the disk) and files with named data
//!   streams (only the unnamed stream would be overwritten), opens the same file with only
//!   `FILE_WRITE_DATA | SYNCHRONIZE` access and no sharing (a file in use fails with a sharing
//!   violation), re-checks its identity, attributes and length through that handle, writes
//!   zeros over its logical length in one pass with a cancellation check per chunk, and flushes
//!   it to the device (`FlushFileBuffers`). The size is checked again after the pass.
//!
//!   Limits: only the logical length is written. The slack between the end of the file and the
//!   end of its last cluster keeps its old bytes, and copies the file system made earlier
//!   (shadow copies, a file that was moved or defragmented, an SSD's remapped blocks) are not
//!   reached.
//!
//! None of them needs admin, opens a network connection or hydrates a cloud-only file.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use candor_os::privacy::clear_data_url;
use candor_os::{
    Browser, BrowserPageLauncher, CancelToken, FileAttributes, FileIdentityInfo, OsError,
    OsErrorKind, OsOperation, OsTarget, OverwriteReport, RecentListsCleaner, RegistryHive,
    RegistryView, SecureOverwriter, WideText,
};
use windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, HANDLE};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    FILE_STANDARD_INFO, FILE_WRITE_DATA, GetFileInformationByHandleEx, SYNCHRONIZE,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::UI::Shell::{
    ApplicationDestinations, IApplicationDestinations, SHARD_PIDL, SHAddToRecentDocs,
};
use windows::core::PCWSTR;

use crate::com::ComApartment;
use crate::error::{from_win32, from_windows};
use crate::identity::identify_as;
use crate::registry::{RegAccess, RegKey, to_nul_units, value_text};
use crate::streams::list_streams;
use crate::walker::HandleInfo;

/// The `App Paths` key holding one subkey per registered program image.
const APP_PATHS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

/// Where `App Paths` entries are read, in order: per-user, then machine-wide (native, 32-bit).
const APP_PATH_SOURCES: [(RegistryHive, RegistryView); 3] = [
    (RegistryHive::CurrentUser, RegistryView::Native),
    (RegistryHive::LocalMachine, RegistryView::Native),
    (RegistryHive::LocalMachine, RegistryView::Wow6432),
];

/// Attributes of a file whose clusters the file system relocates, frees or transforms instead of
/// writing over them in place: zeros written to such a file leave the old bytes on the disk.
const RELOCATING_ATTRIBUTES: [u32; 4] = [
    FileAttributes::COMPRESSED,
    FileAttributes::SPARSE_FILE,
    FileAttributes::ENCRYPTED,
    FileAttributes::OFFLINE,
];

/// The overwrite buffer (zeros), written once per chunk.
const OVERWRITE_CHUNK: usize = 1024 * 1024;

/// The UTF-16 unit of `%`.
const PERCENT_UNIT: u16 = 0x25;

/// The UTF-16 unit of `"`.
const QUOTE_UNIT: u16 = 0x22;

/// The UTF-16 unit of `\`.
const BACKSLASH_UNIT: u16 = 0x5C;

/// The verbatim prefix `\\?\` in UTF-16 units.
const VERBATIM_PREFIX: [u16; 4] = [BACKSLASH_UNIT, BACKSLASH_UNIT, 0x3F, BACKSLASH_UNIT];

/// Finds a browser's executable.
pub trait BrowserLocator: Send + Sync {
    /// The full path of `browser`'s executable.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `OpenBrowserPage`; kind `NotFound` when it is not installed.
    fn locate(&self, browser: Browser) -> Result<PathBuf, OsError>;
} // End of trait BrowserLocator.

/// Starts a program that keeps running after the call returns.
pub trait ProgramStarter: Send + Sync {
    /// Starts `program` with `args` (passed one by one, never through a shell), without
    /// waiting for it.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `OpenBrowserPage` when the program cannot start.
    fn start(&self, program: &Path, args: &[OsString]) -> Result<(), OsError>;
} // End of trait ProgramStarter.

/// Reads the `App Paths` registry entry of a browser's image (read-only).
#[derive(Debug, Default, Clone, Copy)]
pub struct AppPathsLocator;

/// Starts a program detached, with no console streams.
#[derive(Debug, Default, Clone, Copy)]
pub struct DetachedStarter;

/// Opens a browser's own clear-data page.
pub struct WindowsBrowserPageLauncher {
    /// Finds the browser.
    locator: Box<dyn BrowserLocator>,
    /// Starts it.
    starter: Box<dyn ProgramStarter>,
} // End of struct WindowsBrowserPageLauncher.

/// Clears the shell's recent lists.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRecentListsCleaner;

/// Overwrites a file's content in place.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsSecureOverwriter;

impl std::fmt::Debug for WindowsBrowserPageLauncher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WindowsBrowserPageLauncher")
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for WindowsBrowserPageLauncher.

impl Default for WindowsBrowserPageLauncher {
    fn default() -> Self {
        Self::new()
    } // End of fn default.
} // End of impl Default for WindowsBrowserPageLauncher.

impl WindowsBrowserPageLauncher {
    /// The launcher with the `App Paths` locator and the detached starter.
    #[must_use]
    pub fn new() -> Self {
        Self::with_parts(Box::new(AppPathsLocator), Box::new(DetachedStarter))
    } // End of fn new.

    /// The launcher with its parts given (tests pass recording fakes, so no browser starts).
    #[must_use]
    pub fn with_parts(locator: Box<dyn BrowserLocator>, starter: Box<dyn ProgramStarter>) -> Self {
        Self { locator, starter }
    } // End of fn with_parts.
} // End of impl WindowsBrowserPageLauncher.

impl BrowserPageLauncher for WindowsBrowserPageLauncher {
    fn open_clear_data_page(&self, browser: Browser) -> Result<(), OsError> {
        let program: PathBuf = self.locator.locate(browser)?;
        let page: OsString = OsString::from(clear_data_url(browser));

        self.starter.start(&program, &[page])
    } // End of fn open_clear_data_page.
} // End of impl BrowserPageLauncher for WindowsBrowserPageLauncher.

impl BrowserLocator for AppPathsLocator {
    fn locate(&self, browser: Browser) -> Result<PathBuf, OsError> {
        let image: &'static str = image_name(browser);

        for (hive, view) in APP_PATH_SOURCES {
            let found: Option<PathBuf> = read_app_path(hive, view, image)?;
            let usable: Option<PathBuf> = found.filter(|path| is_usable_program(path, image));

            if let Some(program) = usable {
                return Ok(program);
            } // End of if let program.
        } // End of for source.

        Err(page_error(OsTarget::System, OsErrorKind::NotFound))
    } // End of fn locate.
} // End of impl BrowserLocator for AppPathsLocator.

impl ProgramStarter for DetachedStarter {
    /// Drops the child handle without waiting: the browser keeps running after this call, and
    /// Windows keeps no zombie entry for a process whose handle is closed.
    fn start(&self, program: &Path, args: &[OsString]) -> Result<(), OsError> {
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_child| ())
            .map_err(|error| io_error(OsOperation::OpenBrowserPage, program, &error))
    } // End of fn start.
} // End of impl ProgramStarter for DetachedStarter.

impl RecentListsCleaner for WindowsRecentListsCleaner {
    fn clear_recent_documents(&self) -> Result<(), OsError> {
        let flags: u32 = u32::from_ne_bytes(SHARD_PIDL.0.to_ne_bytes());

        // SAFETY: SHARD_PIDL with a null item is the documented "clear all usage data" call;
        // no pointer is passed, so nothing is read.
        unsafe { SHAddToRecentDocs(flags, None) };
        Ok(())
    } // End of fn clear_recent_documents.

    fn clear_jump_lists(&self, app_id: &WideText) -> Result<(), OsError> {
        let operation = OsOperation::ClearJumpLists;
        let to_error =
            |error: windows::core::Error| from_windows(operation, OsTarget::System, &error);
        let Some(app_units) = to_nul_units(app_id) else {
            return Err(OsError::new(
                operation,
                OsTarget::System,
                OsErrorKind::InvalidData,
            ));
        }; // End of let-else app_units.
        let _apartment: ComApartment = ComApartment::enter().map_err(to_error)?;
        // SAFETY: COM is initialized on this thread by `_apartment`, which is dropped after
        // `destinations` (declared later, dropped first).
        let destinations: IApplicationDestinations =
            unsafe { CoCreateInstance(&ApplicationDestinations, None, CLSCTX_INPROC_SERVER) }
                .map_err(to_error)?;

        // SAFETY: `app_units` is NUL-terminated and outlives the call; the object is live.
        unsafe { destinations.SetAppID(PCWSTR(app_units.as_ptr())) }.map_err(to_error)?;
        // SAFETY: the object is live and the call takes no pointer.
        unsafe { destinations.RemoveAllDestinations() }.map_err(to_error)?;
        Ok(())
    } // End of fn clear_jump_lists.
} // End of impl RecentListsCleaner for WindowsRecentListsCleaner.

impl SecureOverwriter for WindowsSecureOverwriter {
    fn overwrite(&self, path: &Path, cancel: &CancelToken) -> Result<OverwriteReport, OsError> {
        check_cancel(path, cancel)?;

        let identity: FileIdentityInfo = identify_plain_file(path)?;

        check_cancel(path, cancel)?;

        let mut file: File = open_exclusive(path)?;

        check_same_file(path, &file, &identity)?;

        let length: u64 = identity.logical_size;

        write_zeros(path, &mut file, length, cancel)?;
        file.sync_all()
            .map_err(|error| overwrite_io_error(path, &error))?;
        check_length(path, &file, length)?;
        Ok(OverwriteReport {
            bytes_written: length,
        })
    } // End of fn overwrite.
} // End of impl SecureOverwriter for WindowsSecureOverwriter.

/// The process image name of `browser`.
fn image_name(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "chrome.exe",
        Browser::Edge => "msedge.exe",
        Browser::Firefox => "firefox.exe",
    } // End of match browser.
} // End of fn image_name.

/// The default value of `App Paths\<image>` under `hive` and `view`; `None` when absent or not
/// text.
fn read_app_path(
    hive: RegistryHive,
    view: RegistryView,
    image: &str,
) -> Result<Option<PathBuf>, OsError> {
    let operation = OsOperation::OpenBrowserPage;
    let key_path = WideText::from_str_units(&format!("{APP_PATHS}\\{image}"));
    let Some(key) = RegKey::open(hive, view, &key_path, RegAccess::Read, operation)? else {
        return Ok(None);
    }; // End of let-else key.
    let default_name = WideText::from_units(Vec::new());
    let value = key.value(&default_name, operation)?;
    let text: Option<WideText> = value.as_ref().and_then(value_text);
    let program: Option<PathBuf> = text.and_then(|found| program_path(found.units()));

    Ok(program)
} // End of fn read_app_path.

/// The program path from an `App Paths` default value: surrounding quotes removed and
/// `%NAME%` variables expanded; `None` for an unknown variable or an unbalanced `%`.
fn program_path(units: &[u16]) -> Option<PathBuf> {
    let unquoted: &[u16] = strip_quotes(units);
    let expanded: OsString = expand_variables(unquoted)?;
    let is_empty = expanded.is_empty();

    (!is_empty).then(|| PathBuf::from(expanded))
} // End of fn program_path.

/// `units` without one pair of surrounding double quotes.
fn strip_quotes(units: &[u16]) -> &[u16] {
    units
        .strip_prefix(&[QUOTE_UNIT])
        .and_then(|rest| rest.strip_suffix(&[QUOTE_UNIT]))
        .unwrap_or(units)
} // End of fn strip_quotes.

/// Expands `%NAME%` from the environment; `None` for an unknown name or an unbalanced `%`.
fn expand_variables(units: &[u16]) -> Option<OsString> {
    let mut expanded = OsString::new();
    let mut segments: usize = 0;

    for (index, segment) in units.split(|unit| *unit == PERCENT_UNIT).enumerate() {
        let is_name = index % 2 == 1;
        let text = OsString::from_wide(segment);

        if is_name {
            expanded.push(std::env::var_os(&text)?);
        } else {
            expanded.push(text);
        } // End of if is_name.

        segments = index + 1;
    } // End of for segment.

    let is_balanced = segments % 2 == 1;

    is_balanced.then_some(expanded)
} // End of fn expand_variables.

/// True when `path` is an absolute path to an existing file named `image`.
fn is_usable_program(path: &Path, image: &str) -> bool {
    let is_absolute = path.is_absolute();
    let has_image_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(image));
    is_absolute && has_image_name && path.is_file()
} // End of fn is_usable_program.

/// Identifies `path` by handle (never following a reparse point) and refuses anything but a
/// plain, single-link, local file reached by its own final path.
fn identify_plain_file(path: &Path) -> Result<FileIdentityInfo, OsError> {
    let is_absolute = path.is_absolute();

    if !is_absolute {
        return Err(overwrite_error(path, OsErrorKind::InvalidData));
    } // End of if not is_absolute.

    let identity: FileIdentityInfo = identify_as(path, OsOperation::OverwriteFile)?;
    let refusal: Option<OsErrorKind> = refusal_of(path, &identity);

    if let Some(kind) = refusal {
        return Err(overwrite_error(path, kind));
    } // End of if let kind.

    refuse_named_streams(path)?;
    Ok(identity)
} // End of fn identify_plain_file.

/// Refuses a file that has named data streams: only its unnamed stream would be overwritten.
fn refuse_named_streams(path: &Path) -> Result<(), OsError> {
    let streams = list_streams(path).map_err(|error| {
        from_windows(OsOperation::OverwriteFile, overwrite_target(path), &error)
    })?;
    let has_named_streams = !streams.is_empty();

    if has_named_streams {
        Err(overwrite_error(path, OsErrorKind::Unsupported))
    } else {
        Ok(())
    } // End of if has_named_streams.
} // End of fn refuse_named_streams.

/// True when any of [`RELOCATING_ATTRIBUTES`] is set: overwriting in place cannot reach the
/// old bytes.
fn is_relocating(attributes: FileAttributes) -> bool {
    RELOCATING_ATTRIBUTES
        .iter()
        .any(|flag| attributes.contains(*flag))
} // End of fn is_relocating.

/// Why `identity` may not be overwritten, if it may not.
fn refusal_of(path: &Path, identity: &FileIdentityInfo) -> Option<OsErrorKind> {
    let attributes: FileAttributes = identity.attributes;
    let is_link = attributes.is_reparse_point() || identity.reparse_tag.is_some();
    let is_cloud_only = attributes.is_cloud_only();
    let is_folder = attributes.is_directory();
    let has_other_names = identity.link_count > 1;
    let is_relocated = is_relocating(attributes);
    let is_elsewhere = !is_same_final_path(path, &identity.final_path);

    if is_link || is_elsewhere {
        Some(OsErrorKind::ReparseNotFollowed)
    } else if is_cloud_only {
        Some(OsErrorKind::CloudNotExpanded)
    } else if is_folder || has_other_names || is_relocated {
        Some(OsErrorKind::Unsupported)
    } else {
        None
    } // End of if is_link.
} // End of fn refusal_of.

/// True when `requested` and the handle's `final_path` name the same path once the verbatim
/// prefix and ASCII case are folded (a parent junction, link or short name makes them differ,
/// which refuses the overwrite: the safe direction).
fn is_same_final_path(requested: &Path, final_path: &Path) -> bool {
    folded_units(requested) == folded_units(final_path)
} // End of fn is_same_final_path.

/// `path` as UTF-16 units without the `\\?\` prefix or a trailing `\`, ASCII letters upper case.
fn folded_units(path: &Path) -> Vec<u16> {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let without_prefix: &[u16] = units.strip_prefix(&VERBATIM_PREFIX).unwrap_or(&units);
    let trimmed: &[u16] = without_prefix
        .strip_suffix(&[BACKSLASH_UNIT])
        .unwrap_or(without_prefix);

    trimmed.iter().map(|unit| fold_ascii(*unit)).collect()
} // End of fn folded_units.

/// One UTF-16 unit with ASCII `a`..`z` raised to upper case.
fn fold_ascii(unit: u16) -> u16 {
    let is_lower_ascii = (0x61..=0x7A).contains(&unit);

    if is_lower_ascii { unit - 0x20 } else { unit }
} // End of fn fold_ascii.

/// Opens `path` with only the access the pass needs (`FILE_WRITE_DATA | SYNCHRONIZE`;
/// `CreateFileW` adds `FILE_READ_ATTRIBUTES`, which the handle queries use), never following a
/// final reparse point or recalling cloud data, with no sharing: a file another process holds
/// open fails with a sharing violation.
fn open_exclusive(path: &Path) -> Result<File, OsError> {
    let flags: u32 = FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_OPEN_NO_RECALL.0;
    let access: u32 = FILE_WRITE_DATA.0 | SYNCHRONIZE.0;

    OpenOptions::new()
        .access_mode(access)
        .share_mode(0)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| overwrite_io_error(path, &error))
} // End of fn open_exclusive.

/// Refuses the open file unless it is the identified one, still a plain single-link file that is
/// not compressed, sparse, encrypted or offline, and still of the identified length (checked
/// before any byte is written).
fn check_same_file(path: &Path, file: &File, identity: &FileIdentityInfo) -> Result<(), OsError> {
    let to_error = |error: windows::core::Error| {
        from_windows(OsOperation::OverwriteFile, overwrite_target(path), &error)
    };
    let id_info: FILE_ID_INFO = query_file(file).map_err(to_error)?;
    let tag_info: FILE_ATTRIBUTE_TAG_INFO = query_file(file).map_err(to_error)?;
    let standard: FILE_STANDARD_INFO = query_file(file).map_err(to_error)?;
    let is_same_volume = id_info.VolumeSerialNumber == identity.key.volume.0;
    let is_same_id = u128::from_le_bytes(id_info.FileId.Identifier) == identity.key.file.0;
    let attributes = FileAttributes(tag_info.FileAttributes);
    let is_plain = !attributes.is_reparse_point() && !attributes.is_directory();
    let is_single_link = standard.NumberOfLinks == 1;
    let is_same_plain_file = is_same_volume && is_same_id && is_plain && is_single_link;
    let is_relocated = is_relocating(attributes);
    let is_same_length = u64::try_from(standard.EndOfFile).ok() == Some(identity.logical_size);

    if !is_same_plain_file {
        Err(overwrite_error(path, OsErrorKind::ReparseNotFollowed))
    } else if is_relocated {
        Err(overwrite_error(path, OsErrorKind::Unsupported))
    } else if !is_same_length {
        Err(overwrite_error(path, OsErrorKind::InvalidData))
    } else {
        Ok(())
    } // End of if not is_same_plain_file.
} // End of fn check_same_file.

/// Writes `length` zero bytes from the start of `file`, checking `cancel` before each chunk.
fn write_zeros(
    path: &Path,
    file: &mut File,
    length: u64,
    cancel: &CancelToken,
) -> Result<(), OsError> {
    let zeros: Vec<u8> = vec![0; OVERWRITE_CHUNK];
    let mut remaining: u64 = length;

    file.seek(SeekFrom::Start(0))
        .map_err(|error| overwrite_io_error(path, &error))?;

    while has_remaining(remaining) {
        check_cancel(path, cancel)?;

        let step: usize = chunk_length(remaining, zeros.len());
        let chunk: &[u8] = zeros.get(..step).unwrap_or(&zeros);
        let written: u64 = u64::try_from(chunk.len()).unwrap_or(remaining);

        file.write_all(chunk)
            .map_err(|error| overwrite_io_error(path, &error))?;
        remaining = remaining.saturating_sub(written);
    } // End of while has_remaining.

    Ok(())
} // End of fn write_zeros.

/// True while bytes are left to overwrite.
fn has_remaining(remaining: u64) -> bool {
    remaining > 0
} // End of fn has_remaining.

/// The next chunk length: `remaining`, at most `capacity`.
fn chunk_length(remaining: u64, capacity: usize) -> usize {
    usize::try_from(remaining).map_or(capacity, |left| left.min(capacity))
} // End of fn chunk_length.

/// Refuses when the file's length changed during the pass.
fn check_length(path: &Path, file: &File, length: u64) -> Result<(), OsError> {
    let standard: FILE_STANDARD_INFO = query_file(file).map_err(|error| {
        from_windows(OsOperation::OverwriteFile, overwrite_target(path), &error)
    })?;
    let is_kept = u64::try_from(standard.EndOfFile).ok() == Some(length);

    if is_kept {
        Ok(())
    } else {
        Err(overwrite_error(path, OsErrorKind::InvalidData))
    } // End of if is_kept.
} // End of fn check_length.

/// Reads one `GetFileInformationByHandleEx` class from an open file.
fn query_file<T: HandleInfo>(file: &File) -> windows::core::Result<T> {
    let mut info: T = T::default();
    let size: u32 = u32::try_from(size_of::<T>())
        .map_err(|_| windows::core::Error::from(ERROR_INVALID_PARAMETER))?;
    let handle = HANDLE(file.as_raw_handle());

    // SAFETY: `handle` belongs to `file`, which stays open for the call; `info` is a writable
    // `T` of `size` bytes and `T::CLASS` fills exactly a `T` (the `HandleInfo` contract).
    unsafe { GetFileInformationByHandleEx(handle, T::CLASS, (&raw mut info).cast(), size) }?;
    Ok(info)
} // End of fn query_file.

/// Fails with `Cancelled` once `cancel` fired.
fn check_cancel(path: &Path, cancel: &CancelToken) -> Result<(), OsError> {
    let is_cancelled = cancel.is_cancelled();

    if is_cancelled {
        Err(OsError::cancelled(
            OsOperation::OverwriteFile,
            overwrite_target(path),
        ))
    } else {
        Ok(())
    } // End of if is_cancelled.
} // End of fn check_cancel.

/// The target of an overwrite error.
fn overwrite_target(path: &Path) -> OsTarget {
    OsTarget::Path(path.to_path_buf())
} // End of fn overwrite_target.

/// An overwrite error of `kind`.
fn overwrite_error(path: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::OverwriteFile, overwrite_target(path), kind)
} // End of fn overwrite_error.

/// An overwrite I/O failure, keeping the Win32 code.
fn overwrite_io_error(path: &Path, error: &std::io::Error) -> OsError {
    io_error(OsOperation::OverwriteFile, path, error)
} // End of fn overwrite_io_error.

/// An I/O failure of `operation` on `path`, mapped through its Win32 code when it has one.
fn io_error(operation: OsOperation, path: &Path, error: &std::io::Error) -> OsError {
    let target = OsTarget::Path(path.to_path_buf());
    let code: Option<u32> = error.raw_os_error().and_then(|raw| u32::try_from(raw).ok());

    match code {
        Some(win32) => from_win32(operation, target, win32),
        None => OsError::new(operation, target, OsErrorKind::Other),
    } // End of match code.
} // End of fn io_error.

/// A browser-page error of `kind`.
fn page_error(target: OsTarget, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::OpenBrowserPage, target, kind)
} // End of fn page_error.

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn app_path_values_lose_quotes_and_expand_variables() {
        let program = program_path(&units("\"C:\\Apps\\chrome.exe\"")).unwrap();

        assert_eq!(program, PathBuf::from("C:\\Apps\\chrome.exe"));
        assert!(program_path(&units("%CANDOR_SURELY_UNSET_VAR%\\x.exe")).is_none());
        assert!(program_path(&units("C:\\a%b.exe")).is_none());
        assert!(program_path(&units("")).is_none());
    }

    #[test]
    fn final_paths_compare_without_the_verbatim_prefix_and_case() {
        assert!(is_same_final_path(
            Path::new("D:\\Root\\a.bin"),
            Path::new("\\\\?\\d:\\root\\A.BIN")
        ));
        assert!(!is_same_final_path(
            Path::new("D:\\Root\\link\\a.bin"),
            Path::new("\\\\?\\D:\\Elsewhere\\a.bin")
        ));
    }

    fn plain_identity(path: &Path, attributes: u32) -> FileIdentityInfo {
        FileIdentityInfo {
            key: candor_os::FileKey {
                volume: candor_os::VolumeSerial(1),
                file: candor_os::FileId(2),
            },
            final_path: path.to_path_buf(),
            link_count: 1,
            attributes: FileAttributes(attributes),
            reparse_tag: None,
            logical_size: 10,
            allocated_size: Some(4096),
            times: candor_os::Timestamps::default(),
        }
    }

    #[test]
    fn relocating_attributes_refuse_the_overwrite() {
        let path = Path::new("D:\\Root\\a.bin");

        for flag in [
            FileAttributes::COMPRESSED,
            FileAttributes::SPARSE_FILE,
            FileAttributes::ENCRYPTED,
        ] {
            let identity = plain_identity(path, FileAttributes::ARCHIVE | flag);

            assert_eq!(
                refusal_of(path, &identity),
                Some(OsErrorKind::Unsupported),
                "{flag:#x}"
            );
        }
        // Offline content is cloud-held first: refused without recalling it.
        let offline = plain_identity(path, FileAttributes::OFFLINE);
        assert_eq!(
            refusal_of(path, &offline),
            Some(OsErrorKind::CloudNotExpanded)
        );
    }

    #[test]
    fn a_plain_archive_or_hidden_file_is_not_refused() {
        let path = Path::new("D:\\Root\\a.bin");
        let identity = plain_identity(path, FileAttributes::ARCHIVE | FileAttributes::HIDDEN);

        assert_eq!(refusal_of(path, &identity), None);
        assert!(!is_relocating(identity.attributes));
    }

    #[test]
    fn jump_lists_refuse_an_app_id_with_an_embedded_nul_before_any_com_call() {
        let app_id = WideText::from_units(vec![0x41, 0, 0x42]);

        let refused = WindowsRecentListsCleaner
            .clear_jump_lists(&app_id)
            .unwrap_err();

        assert_eq!(refused.kind(), OsErrorKind::InvalidData);
        assert_eq!(refused.operation(), OsOperation::ClearJumpLists);
    }

    #[test]
    fn chunks_never_exceed_the_buffer_and_end_at_zero() {
        assert_eq!(chunk_length(10, 4), 4);
        assert_eq!(chunk_length(3, 4), 3);
        assert!(!has_remaining(0));
    }
}
