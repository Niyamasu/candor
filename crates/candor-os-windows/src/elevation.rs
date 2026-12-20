//! The Windows `Elevation`: the token's elevation state, and the one-shot exchange with
//! `candor-elevated.exe` (PLAN.md "Elevation" steps 2 to 4).
//!
//! [`WindowsElevation::run_elevated`] creates the private pipe, starts the helper next to the
//! current executable with `ShellExecuteExW` verb `runas` (one UAC prompt) and
//! `SEE_MASK_NOCLOSEPROCESS`, accepts only that process as the pipe client, sends the request,
//! reads the size-limited response and waits for the helper to exit. Callers show the operation
//! and its reason first. Tests never call `run_elevated` (it would prompt); they exercise the
//! pipe and the helper's handler directly. [`WindowsElevation`]'s `ElevatedSessions::open_session`
//! starts the helper the same way for a streaming operation (block reads, MFT metadata) and
//! returns a [`PipeLink`] over the accepted connection instead of one response.
//!
//! It also holds the two Win32 pieces the helper needs besides the pipe: the `StateFlagsNNNN`
//! values of the Disk Cleanup handlers ([`VolumeCachesKey`]) and the privileged owner and DACL
//! restore through one verified handle ([`restore_security_by_handle`]).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use candor_os::{
    CancelToken, ElevatedLink, ElevatedSessions, Elevation, OsError, OsErrorKind, OsOperation,
    OsTarget,
};
use candor_os::{FileId, FileKey, VolumeSerial};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, HANDLE, WAIT_EVENT, WAIT_OBJECT_0, WAIT_TIMEOUT,
    WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ACCESS_RIGHTS, FILE_ID_INFO, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ,
    KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, RRF_RT_REG_DWORD,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteKeyW, RegDeleteTreeW, RegEnumKeyExW,
    RegGetValueW, RegOpenKeyExW, RegSetKeyValueW,
};
use windows::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{PCWSTR, PWSTR};

use crate::com::ComApartment;
use crate::error::from_windows;
use crate::handle::OwnedHandle;
use crate::pipe::{FrameLimits, PipeConnection, PipeServer};
use crate::security::{ParsedDescriptor, SecurityTarget, apply_dacl, apply_owner};
use crate::token::RestorePrivilege;
use crate::walker::{METADATA_FLAGS, open_handle, query_info};
use crate::wide::to_wide_nul;

/// The helper's file name, next to the current executable.
pub const HELPER_FILE_NAME: &str = "candor-elevated.exe";

/// The helper's command-line switch that names the pipe.
pub const PIPE_SWITCH: &str = "--pipe";

/// The longest the exchange may take after the UAC prompt was answered.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// How long one wait for the helper's exit lasts before cancellation is checked again.
const EXIT_WAIT_SLICE_MS: u32 = 100;

/// Elevation through `candor-elevated.exe`.
#[derive(Debug, Clone)]
pub struct WindowsElevation {
    helper: PathBuf,
    limits: FrameLimits,
} // End of struct WindowsElevation.

impl WindowsElevation {
    /// Uses the helper next to the current executable, with the protocol's size limits.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `Elevate` when the current executable's folder is unknown.
    pub fn next_to_current_exe(limits: FrameLimits) -> Result<Self, OsError> {
        let current: PathBuf = std::env::current_exe().map_err(|error| {
            OsError::new(
                OsOperation::Elevate,
                OsTarget::System,
                OsErrorKind::NotFound,
            )
            .with_source(error)
        })?;
        let folder: &Path = current
            .parent()
            .ok_or_else(|| elevate_error(OsErrorKind::NotFound))?;

        Ok(Self {
            helper: folder.join(HELPER_FILE_NAME),
            limits,
        })
    } // End of fn next_to_current_exe.

    /// The helper executable this value starts.
    #[must_use]
    pub fn helper(&self) -> &Path {
        &self.helper
    } // End of fn helper.

    /// Sends `request` on an accepted connection and reads the response.
    fn exchange(
        &self,
        connection: &PipeConnection,
        request: &[u8],
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, OsError> {
        connection
            .send(request, cancel)
            .map_err(crate::pipe::PipeError::into_os_error)?;
        connection
            .receive(self.limits.response_bytes, cancel)
            .map_err(crate::pipe::PipeError::into_os_error)
    } // End of fn exchange.
} // End of impl WindowsElevation.

impl Elevation for WindowsElevation {
    fn is_elevated(&self) -> Result<bool, OsError> {
        crate::token::is_elevated()
    } // End of fn is_elevated.

    fn run_elevated(&self, request: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, OsError> {
        check_request_size(request, self.limits)?;

        let deadline_cancel: CancelToken =
            cancel.with_deadline(std::time::Instant::now() + EXCHANGE_TIMEOUT);
        let server: PipeServer =
            PipeServer::create().map_err(crate::pipe::PipeError::into_os_error)?;
        let helper: OwnedHandle = launch_elevated(&self.helper, server.name())?;
        let helper_pid: u32 = process_id(&helper)?;
        let connection: PipeConnection = server
            .accept(helper_pid, Some(&helper), &deadline_cancel)
            .map_err(crate::pipe::PipeError::into_os_error)?;
        let response: Vec<u8> = self.exchange(&connection, request, &deadline_cancel)?;

        drop(connection);
        wait_for_exit(&helper, &deadline_cancel)?;
        Ok(response)
    } // End of fn run_elevated.
} // End of impl Elevation for WindowsElevation.

impl ElevatedSessions for WindowsElevation {
    fn open_session(
        &self,
        request: &[u8],
        cancel: &CancelToken,
    ) -> Result<Box<dyn ElevatedLink>, OsError> {
        check_request_size(request, self.limits)?;

        let server: PipeServer =
            PipeServer::create().map_err(crate::pipe::PipeError::into_os_error)?;
        let helper: OwnedHandle = launch_elevated(&self.helper, server.name())?;
        let helper_pid: u32 = process_id(&helper)?;
        // The connect and the first request are bounded like a one-shot exchange, so a helper
        // that never connects (a dismissed or stuck prompt) cannot block until the user cancels;
        // the open link keeps the caller's own token.
        let setup_cancel: CancelToken =
            cancel.with_deadline(std::time::Instant::now() + EXCHANGE_TIMEOUT);
        let connection: PipeConnection = server
            .accept(helper_pid, Some(&helper), &setup_cancel)
            .map_err(crate::pipe::PipeError::into_os_error)?;

        connection
            .send(request, &setup_cancel)
            .map_err(crate::pipe::PipeError::into_os_error)?;

        let link = PipeLink {
            connection,
            cancel: cancel.clone(),
            _helper: Some(helper),
        };

        Ok(Box::new(link))
    } // End of fn open_session.
} // End of impl ElevatedSessions for WindowsElevation.

/// One open streaming session with the helper (block reads, MFT metadata): the accepted pipe
/// and, when Candor started it, the helper's process handle. Dropping it closes the pipe first,
/// so a helper still waiting for a request sees the broken pipe and exits.
#[derive(Debug)]
pub struct PipeLink {
    /// The accepted connection (declared first, so it closes before the process handle).
    connection: PipeConnection,
    /// Cancels a blocked send or receive.
    cancel: CancelToken,
    /// The helper process, kept open for the life of the session.
    _helper: Option<OwnedHandle>,
} // End of struct PipeLink.

impl PipeLink {
    /// A link over an already accepted connection with no helper process to hold (used by
    /// in-process tests that run the helper's serve loop on a thread).
    #[must_use]
    pub fn new(connection: PipeConnection, cancel: CancelToken) -> Self {
        Self {
            connection,
            cancel,
            _helper: None,
        }
    } // End of fn new.
} // End of impl PipeLink.

impl ElevatedLink for PipeLink {
    fn send(&mut self, frame: &[u8]) -> Result<(), OsError> {
        self.connection
            .send(frame, &self.cancel)
            .map_err(crate::pipe::PipeError::into_os_error)
    } // End of fn send.

    fn receive(&mut self, limit: usize) -> Result<Vec<u8>, OsError> {
        self.connection
            .receive(limit, &self.cancel)
            .map_err(crate::pipe::PipeError::into_os_error)
    } // End of fn receive.
} // End of impl ElevatedLink for PipeLink.

/// Limits where this process loads DLLs from to System32 (`SetDefaultDllDirectories` with
/// `LOAD_LIBRARY_SEARCH_SYSTEM32`), so a DLL planted next to the helper in a user-writable
/// install folder is never loaded into the elevated process later. The helper calls it before
/// anything else; its link flag `/DEPENDENTLOADFLAG:0x800` covers the DLLs the loader maps
/// before `main`.
///
/// # Errors
///
/// [`OsError`] with operation `Elevate` when the OS refuses the setting.
pub fn restrict_dll_search_to_system32() -> Result<(), OsError> {
    // SAFETY: the flag is a documented constant; the call only changes this process's DLL
    // search order.
    let restricted = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };

    restricted.map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))
} // End of fn restrict_dll_search_to_system32.

/// Refuses a request larger than `limits` allows, before anything starts.
fn check_request_size(request: &[u8], limits: FrameLimits) -> Result<(), OsError> {
    let is_too_large = request.len() > limits.request_bytes;

    if is_too_large {
        return Err(OsError::new(
            OsOperation::PipeIo,
            OsTarget::System,
            OsErrorKind::InvalidData,
        ));
    } // End of if is_too_large.

    Ok(())
} // End of fn check_request_size.

/// Starts `helper --pipe <name>` elevated (UAC prompt) and returns its process handle.
fn launch_elevated(helper: &Path, pipe_name: &str) -> Result<OwnedHandle, OsError> {
    let _apartment: ComApartment = ComApartment::enter()
        .map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))?;
    let verb: Vec<u16> = to_wide_nul(OsStr::new("runas"));
    let file: Vec<u16> = to_wide_nul(helper.as_os_str());
    let parameters_text: String = format!("{PIPE_SWITCH} {pipe_name}");
    let parameters: Vec<u16> = to_wide_nul(OsStr::new(&parameters_text));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(u32::MAX),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    // SAFETY: `info` is fully initialized with cbSize set, and every string it points to is
    // NUL-terminated and outlives the call.
    let launched = unsafe { ShellExecuteExW(&raw mut info) };

    launched.map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))?;

    // SAFETY: with SEE_MASK_NOCLOSEPROCESS the caller owns `hProcess` and must close it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(info.hProcess) };

    owned.ok_or_else(|| elevate_error(OsErrorKind::NotFound))
} // End of fn launch_elevated.

/// The process id behind a process handle.
fn process_id(process: &OwnedHandle) -> Result<u32, OsError> {
    // SAFETY: `process` is an open process handle.
    let pid: u32 = unsafe { GetProcessId(process.raw()) };
    let is_unknown = pid == 0;

    if is_unknown {
        Err(elevate_error(OsErrorKind::NotFound))
    } else {
        Ok(pid)
    } // End of if is_unknown.
} // End of fn process_id.

/// Waits for the helper to exit, checking `cancel` between slices.
fn wait_for_exit(process: &OwnedHandle, cancel: &CancelToken) -> Result<(), OsError> {
    let handle: HANDLE = process.raw();

    loop {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            break Err(OsError::cancelled(OsOperation::Elevate, OsTarget::System));
        } // End of if is_cancelled.

        // SAFETY: `handle` is an open process handle for the duration of the call.
        let waited: WAIT_EVENT = unsafe { WaitForSingleObject(handle, EXIT_WAIT_SLICE_MS) };

        if waited == WAIT_OBJECT_0 {
            break Ok(());
        } else if waited != WAIT_TIMEOUT {
            break Err(elevate_error(OsErrorKind::Other));
        } // End of if waited.
    } // End of loop waited.
} // End of fn wait_for_exit.

/// An `Elevate` error of `kind`.
fn elevate_error(kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::Elevate, OsTarget::System, kind)
} // End of fn elevate_error.

/// The Disk Cleanup handler keys, under `HKEY_LOCAL_MACHINE`.
pub const VOLUME_CACHES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches";

/// The only `HKEY_CURRENT_USER` key the test-key functions touch.
pub const TEST_KEY_ROOT: &str = r"Software\CandorTest";

/// The rights `VolumeCachesKey::machine` asks for: enumerate the handler keys, query and set
/// their values; never delete, create keys or change security.
const MACHINE_KEY_ACCESS: REG_SAM_FLAGS =
    REG_SAM_FLAGS(KEY_ENUMERATE_SUB_KEYS.0 | KEY_QUERY_VALUE.0 | KEY_SET_VALUE.0);

/// The longest registry key name, plus its NUL.
const MAX_KEY_NAME_UNITS: usize = 256;

/// The `StateFlagsNNNN` values under the Disk Cleanup handler keys: the real
/// `HKLM\...\VolumeCaches` (elevated helper only) or a test copy under
/// `HKCU\Software\CandorTest\<name>`.
#[derive(Debug)]
pub struct VolumeCachesKey {
    key: OwnedKey,
} // End of struct VolumeCachesKey.

impl VolumeCachesKey {
    /// Opens `HKLM\...\VolumeCaches` with only the rights the Disk Cleanup selection needs:
    /// listing the handler keys and querying and setting their values (setting them needs
    /// administrator rights). Call it only for a Disk Cleanup request.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand`, kind `AccessDenied` when not elevated.
    pub fn machine() -> Result<Self, OsError> {
        let key: OwnedKey = open_key(HKEY_LOCAL_MACHINE, VOLUME_CACHES_KEY, MACHINE_KEY_ACCESS)?;

        Ok(Self { key })
    } // End of fn machine.

    /// Creates `HKCU\Software\CandorTest\<name>` with one empty subkey per handler, for tests.
    /// `name` must be 1 to 64 ASCII letters, digits or hyphens.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand`: `InvalidData` for a bad name, else the OS error.
    pub fn create_test_key(name: &str, handlers: &[&str]) -> Result<Self, OsError> {
        let path: String = test_key_path(name)?;
        let key: OwnedKey = create_key(HKEY_CURRENT_USER, &path)?;

        for handler in handlers {
            let child: OwnedKey = create_key(key.0, handler)?;

            drop(child);
        } // End of for handler.

        Ok(Self { key })
    } // End of fn create_test_key.

    /// Deletes `HKCU\Software\CandorTest\<name>` and everything below it, then the empty
    /// `Software\CandorTest` key when no other test key remains.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand`: `InvalidData` for a bad name, else the OS error.
    pub fn delete_test_key(name: &str) -> Result<(), OsError> {
        let path: String = test_key_path(name)?;
        let wide: Vec<u16> = to_wide_nul(OsStr::new(&path));

        // SAFETY: `wide` is a NUL-terminated subkey path alive for the call.
        let status: WIN32_ERROR =
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(wide.as_ptr())) };

        check_registry(status)?;

        let root: Vec<u16> = to_wide_nul(OsStr::new(TEST_KEY_ROOT));

        // SAFETY: `root` is a NUL-terminated subkey path alive for the call. RegDeleteKeyW only
        // deletes a key without subkeys, so another test's key keeps the root alive; that
        // refusal is expected and ignored.
        let _: WIN32_ERROR = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(root.as_ptr())) };
        Ok(())
    } // End of fn delete_test_key.

    /// The handler key names.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand` when the keys cannot be listed.
    pub fn handler_names(&self) -> Result<Vec<String>, OsError> {
        let mut names: Vec<String> = Vec::new();
        let mut index: u32 = 0;

        loop {
            let mut buffer = [0_u16; MAX_KEY_NAME_UNITS];
            let mut length: u32 = u32::try_from(MAX_KEY_NAME_UNITS).unwrap_or(0);

            // SAFETY: `buffer` holds `length` units; every other optional pointer is null.
            let status: WIN32_ERROR = unsafe {
                RegEnumKeyExW(
                    self.key.0,
                    index,
                    Some(PWSTR(buffer.as_mut_ptr())),
                    &raw mut length,
                    None,
                    None,
                    None,
                    None,
                )
            };

            if status == ERROR_NO_MORE_ITEMS {
                break Ok(names);
            } // End of if status.

            check_registry(status)?;
            names.push(key_name(&buffer, length)?);
            index = index.saturating_add(1);
        } // End of loop index.
    } // End of fn handler_names.

    /// The `REG_DWORD` `value` under `handler`, or `None` when it is not set.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand` when it cannot be read.
    pub fn read_dword(&self, handler: &str, value: &str) -> Result<Option<u32>, OsError> {
        let subkey: Vec<u16> = to_wide_nul(OsStr::new(handler));
        let name: Vec<u16> = to_wide_nul(OsStr::new(value));
        let mut data: u32 = 0;
        let mut size: u32 = 4;

        // SAFETY: both names are NUL-terminated and alive; `data` holds the 4 bytes `size` says.
        let status: WIN32_ERROR = unsafe {
            RegGetValueW(
                self.key.0,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(name.as_ptr()),
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut data).cast()),
                Some(&raw mut size),
            )
        };

        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        } // End of if status.

        check_registry(status)?;
        Ok(Some(data))
    } // End of fn read_dword.

    /// Sets the `REG_DWORD` `value` under `handler` to `data`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand` when it cannot be written.
    pub fn write_dword(&self, handler: &str, value: &str, data: u32) -> Result<(), OsError> {
        let subkey: Vec<u16> = to_wide_nul(OsStr::new(handler));
        let name: Vec<u16> = to_wide_nul(OsStr::new(value));
        let bytes: [u8; 4] = data.to_le_bytes();

        // SAFETY: both names are NUL-terminated and alive; `bytes` holds the 4 bytes passed.
        let status: WIN32_ERROR = unsafe {
            RegSetKeyValueW(
                self.key.0,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(name.as_ptr()),
                REG_DWORD.0,
                Some(bytes.as_ptr().cast()),
                4,
            )
        };

        check_registry(status)
    } // End of fn write_dword.

    /// Deletes `value` under `handler`; an absent value is not an error.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand` when it cannot be deleted.
    pub fn delete_value(&self, handler: &str, value: &str) -> Result<(), OsError> {
        let subkey: Vec<u16> = to_wide_nul(OsStr::new(handler));
        let name: Vec<u16> = to_wide_nul(OsStr::new(value));

        // SAFETY: both names are NUL-terminated and alive for the call.
        let status: WIN32_ERROR = unsafe {
            RegDeleteKeyValueW(self.key.0, PCWSTR(subkey.as_ptr()), PCWSTR(name.as_ptr()))
        };
        let is_absent = status == ERROR_FILE_NOT_FOUND;

        if is_absent {
            Ok(())
        } else {
            check_registry(status)
        } // End of if is_absent.
    } // End of fn delete_value.
} // End of impl VolumeCachesKey.

/// An open registry key, closed on drop.
#[derive(Debug)]
struct OwnedKey(HKEY);

impl OwnedKey {
    /// Takes ownership of `key`.
    ///
    /// # Safety
    ///
    /// `key` must be a key handle just opened or created for the caller (not a predefined
    /// root such as `HKEY_LOCAL_MACHINE`) that nothing else closes.
    unsafe fn new(key: HKEY) -> Self {
        Self(key)
    } // End of fn new.
} // End of impl OwnedKey.

impl Drop for OwnedKey {
    fn drop(&mut self) {
        // SAFETY: the key was opened for this value (see `new`) and is closed once, here.
        //
        // Drop cannot report a failure; closing an open key fails only on a bug.
        let _: WIN32_ERROR = unsafe { RegCloseKey(self.0) };
    } // End of fn drop.
} // End of impl Drop for OwnedKey.

// SAFETY: a registry key handle may be used and closed from any thread; this type gives no
// access to memory behind it and closes it once.
unsafe impl Send for OwnedKey {}

// SAFETY: shared references only pass the handle value to thread-safe registry calls.
unsafe impl Sync for OwnedKey {}

/// Opens `path` under `root` with `access`.
fn open_key(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> Result<OwnedKey, OsError> {
    let wide: Vec<u16> = to_wide_nul(OsStr::new(path));
    let mut key = HKEY::default();

    // SAFETY: `wide` is a NUL-terminated subkey path alive for the call; `key` is a valid out
    // pointer.
    let status: WIN32_ERROR =
        unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), None, access, &raw mut key) };

    check_registry(status)?;

    // SAFETY: RegOpenKeyExW just opened `key` for us.
    Ok(unsafe { OwnedKey::new(key) })
} // End of fn open_key.

/// Creates (or opens) `path` under `root` for reading and writing.
fn create_key(root: HKEY, path: &str) -> Result<OwnedKey, OsError> {
    let wide: Vec<u16> = to_wide_nul(OsStr::new(path));
    let mut key = HKEY::default();

    // SAFETY: `wide` is a NUL-terminated subkey path alive for the call; `key` is a valid out
    // pointer; no class, security attributes or disposition are passed.
    let status: WIN32_ERROR = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(wide.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            None,
            &raw mut key,
            None,
        )
    };

    check_registry(status)?;

    // SAFETY: RegCreateKeyExW just opened `key` for us.
    Ok(unsafe { OwnedKey::new(key) })
} // End of fn create_key.

/// `Software\CandorTest\<name>`, or `InvalidData` for an unsafe name.
fn test_key_path(name: &str) -> Result<String, OsError> {
    let is_valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');

    if is_valid {
        Ok(format!(r"{TEST_KEY_ROOT}\{name}"))
    } else {
        Err(registry_error(OsErrorKind::InvalidData))
    } // End of if is_valid.
} // End of fn test_key_path.

/// The name in an enumeration buffer.
fn key_name(buffer: &[u16], length: u32) -> Result<String, OsError> {
    let end: usize = usize::try_from(length).unwrap_or(usize::MAX);
    let units: &[u16] = buffer
        .get(..end)
        .ok_or_else(|| registry_error(OsErrorKind::InvalidData))?;

    String::from_utf16(units).map_err(|_| registry_error(OsErrorKind::InvalidData))
} // End of fn key_name.

/// `Ok` for `ERROR_SUCCESS`, else the registry error.
fn check_registry(status: WIN32_ERROR) -> Result<(), OsError> {
    let is_success = status.0 == 0;

    if is_success {
        Ok(())
    } else {
        Err(crate::error::from_win32(
            OsOperation::RunCommand,
            OsTarget::System,
            status.0,
        ))
    } // End of if is_success.
} // End of fn check_registry.

/// A `RunCommand` error of `kind` for the registry.
fn registry_error(kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::RunCommand, OsTarget::System, kind)
} // End of fn registry_error.

/// Restores the owner and DACL in `sddl` on `path` through one handle: opened without
/// following a reparse point, its file key checked against `expected_key` on that same handle,
/// then written through it. `SeRestorePrivilege` is enabled on the process token (when held,
/// that is elevated) only for this call, before the open, so the backup-semantics handle gets
/// `WRITE_DAC` and `WRITE_OWNER` even on a DACL that excludes Administrators and any owner SID
/// can be written. An owner the OS still refuses is an error, never a silent skip. SACLs are
/// not written (Phase 2).
///
/// # Errors
///
/// [`OsError`] with operation `ApplyMetadata`: `InvalidData` for another file or a bad SDDL,
/// `NeedsElevation` for a refused owner, else the OS error.
pub fn restore_security_by_handle(
    path: &Path,
    expected_key: FileKey,
    sddl: &str,
) -> Result<(), OsError> {
    let target = || OsTarget::Path(path.to_path_buf());
    let failed =
        |error: &windows::core::Error| from_windows(OsOperation::ApplyMetadata, target(), error);
    let names_owner = sddl.starts_with("O:");
    let owner_access: u32 = if names_owner { WRITE_OWNER.0 } else { 0 };
    let access =
        FILE_ACCESS_RIGHTS(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0 | WRITE_DAC.0 | owner_access);
    let privilege: RestorePrivilege = RestorePrivilege::enable()?;
    let handle: OwnedHandle =
        open_handle(path, access, METADATA_FLAGS).map_err(|error| failed(&error))?;
    let info: FILE_ID_INFO = query_info(&handle).map_err(|error| failed(&error))?;
    let key = FileKey {
        volume: VolumeSerial(info.VolumeSerialNumber),
        file: FileId(u128::from_le_bytes(info.FileId.Identifier)),
    };
    let is_other_file = key != expected_key;

    if is_other_file {
        return Err(OsError::new(
            OsOperation::ApplyMetadata,
            target(),
            OsErrorKind::InvalidData,
        ));
    } // End of if is_other_file.

    let parsed: ParsedDescriptor = ParsedDescriptor::parse(sddl).map_err(|error| failed(&error))?;
    let owner_written: bool =
        apply_owner(SecurityTarget::Handle(&handle), &parsed).map_err(|error| failed(&error))?;
    let is_owner_refused = names_owner && !owner_written;

    if is_owner_refused {
        return Err(OsError::new(
            OsOperation::ApplyMetadata,
            target(),
            OsErrorKind::NeedsElevation,
        ));
    } // End of if is_owner_refused.

    apply_dacl(SecurityTarget::Handle(&handle), &parsed).map_err(|error| failed(&error))?;
    drop(handle);
    drop(privilege);
    Ok(())
} // End of fn restore_security_by_handle.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_is_resolved_next_to_the_current_exe() {
        let limits = FrameLimits {
            request_bytes: 64,
            response_bytes: 64,
        };
        let elevation = WindowsElevation::next_to_current_exe(limits).unwrap();
        let folder = std::env::current_exe().unwrap();

        assert_eq!(elevation.helper().parent(), folder.parent());
        assert!(elevation.helper().ends_with(HELPER_FILE_NAME));
    } // End of fn helper_is_resolved_next_to_the_current_exe.

    #[test]
    fn an_oversized_request_is_refused_before_anything_starts() {
        let limits = FrameLimits {
            request_bytes: 4,
            response_bytes: 64,
        };
        // The size check is tested on its own: calling the real run_elevated here would start
        // the helper through UAC if the check ever regressed.
        let refused = check_request_size(b"12345", limits).unwrap_err();

        assert_eq!(refused.kind(), OsErrorKind::InvalidData);
        assert!(check_request_size(b"1234", limits).is_ok());
    } // End of fn an_oversized_request_is_refused_before_anything_starts.
} // End of mod tests.
