//! Files in use, through the Restart Manager: `RmStartSession`, `RmRegisterResources`,
//! `RmGetList`, `RmEndSession` (in `Drop`). Query only: `RmShutdown` and `RmRestart` are never
//! called, so no process is ever closed or restarted.

use std::path::Path;

use candor_os::{
    CancelToken, FileTime, InUseProbe, OsError, OsErrorKind, OsOperation, OsTarget, ProcessUse,
};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, WIN32_ERROR};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows::core::{PCWSTR, PWSTR};

use crate::error::from_win32;
use crate::wide::{from_wide_nul, to_wide_nul};

/// How many times `RmGetList` is retried when the list grew between the size query and the
/// read (the documented `ERROR_MORE_DATA` case).
const MAX_LIST_ATTEMPTS: usize = 8;

/// The first list capacity tried.
const INITIAL_CAPACITY: u32 = 8;

/// The largest list accepted (far above any real count; bounds the allocation).
const MAX_CAPACITY: u32 = 65_536;

/// Finds the processes using a file with the Restart Manager.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsInUse;

impl WindowsInUse {
    /// The probe.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsInUse.

impl InUseProbe for WindowsInUse {
    fn users_of(&self, path: &Path, cancel: &CancelToken) -> Result<Vec<ProcessUse>, OsError> {
        let session: RmSession = RmSession::start(path)?;

        session.register(path)?;
        session.list(path, cancel)
    } // End of fn users_of.
} // End of impl InUseProbe for WindowsInUse.

/// One Restart Manager session; ended in `Drop`. Created only by [`RmSession::start`], so it
/// always holds a session this value started.
struct RmSession(u32);

impl RmSession {
    /// Starts a session.
    fn start(path: &Path) -> Result<Self, OsError> {
        let mut handle: u32 = 0;
        let mut key = [0_u16; CCH_RM_SESSION_KEY as usize + 1];

        // SAFETY: `handle` is a valid out pointer and `key` holds CCH_RM_SESSION_KEY + 1 units,
        // the size the call documents.
        let status: WIN32_ERROR =
            unsafe { RmStartSession(&raw mut handle, None, PWSTR(key.as_mut_ptr())) };

        check(status, path)?;
        Ok(Self(handle))
    } // End of fn start.

    /// Registers `path` as the one resource of the session.
    fn register(&self, path: &Path) -> Result<(), OsError> {
        let is_relative = !path.is_absolute();

        if is_relative {
            return Err(in_use_error(path, OsErrorKind::InvalidData));
        } // End of if is_relative.

        let wide: Vec<u16> = to_wide_nul(path.as_os_str());
        let names: [PCWSTR; 1] = [PCWSTR(wide.as_ptr())];

        // SAFETY: `names` holds one NUL-terminated path that outlives the call; the session is
        // open.
        let status: WIN32_ERROR = unsafe { RmRegisterResources(self.0, Some(&names), None, None) };

        check(status, path)
    } // End of fn register.

    /// Lists the processes using the registered file, growing the buffer when the list grew
    /// between passes.
    fn list(&self, path: &Path, cancel: &CancelToken) -> Result<Vec<ProcessUse>, OsError> {
        let mut capacity: u32 = INITIAL_CAPACITY;

        for _attempt in 0..MAX_LIST_ATTEMPTS {
            let is_cancelled = cancel.is_cancelled();

            if is_cancelled {
                return Err(OsError::cancelled(
                    OsOperation::QueryFilesInUse,
                    OsTarget::Path(path.to_path_buf()),
                ));
            } // End of if is_cancelled.

            match self.read_list(capacity, path)? {
                ListRead::Complete(users) => return Ok(users),
                ListRead::NeedsMore(needed) => capacity = next_capacity(capacity, needed, path)?,
            } // End of match read_list.
        } // End of for attempt.

        Err(in_use_error(path, OsErrorKind::Other))
    } // End of fn list.

    /// One `RmGetList` pass with room for `capacity` entries.
    fn read_list(&self, capacity: u32, path: &Path) -> Result<ListRead, OsError> {
        let length: usize = usize::try_from(capacity).unwrap_or(0);
        let mut infos: Vec<RM_PROCESS_INFO> = vec![RM_PROCESS_INFO::default(); length];
        let mut needed: u32 = 0;
        let mut count: u32 = capacity;
        let mut reasons: u32 = 0;

        // SAFETY: `infos` holds `count` entries and outlives the call; every out pointer is
        // valid.
        let status: WIN32_ERROR = unsafe {
            RmGetList(
                self.0,
                &raw mut needed,
                &raw mut count,
                Some(infos.as_mut_ptr()),
                &raw mut reasons,
            )
        };

        if status == ERROR_MORE_DATA {
            return Ok(ListRead::NeedsMore(needed));
        } // End of if status.

        check(status, path)?;

        let filled: usize = usize::try_from(count).unwrap_or(0).min(infos.len());

        infos.truncate(filled);
        Ok(ListRead::Complete(infos.iter().map(process_use).collect()))
    } // End of fn read_list.
} // End of impl RmSession.

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: the session was started by `start` and is ended exactly once, here.
        //
        // Drop cannot report a failure; the session is released by the OS at process exit, so
        // the status is deliberately ignored.
        let _: WIN32_ERROR = unsafe { RmEndSession(self.0) };
    } // End of fn drop.
} // End of impl Drop for RmSession.

/// The outcome of one `RmGetList` pass.
enum ListRead {
    /// The whole list.
    Complete(Vec<ProcessUse>),
    /// The list needs this many entries.
    NeedsMore(u32),
} // End of enum ListRead.

/// The capacity for the next pass: at least `needed` and more than `current`, so every retry
/// asks for a larger buffer; an implausible size is an error.
fn next_capacity(current: u32, needed: u32, path: &Path) -> Result<u32, OsError> {
    let grown: u32 = needed.max(current.saturating_mul(2));
    let is_too_large = grown > MAX_CAPACITY;

    if is_too_large {
        Err(in_use_error(path, OsErrorKind::InvalidData))
    } else {
        Ok(grown)
    } // End of if is_too_large.
} // End of fn next_capacity.

/// The portable form of one Restart Manager entry.
fn process_use(info: &RM_PROCESS_INFO) -> ProcessUse {
    let name: String = from_wide_nul(&info.strAppName)
        .to_string_lossy()
        .into_owned();

    ProcessUse {
        pid: info.Process.dwProcessId,
        start_time: file_time(info.Process.ProcessStartTime),
        name,
    }
} // End of fn process_use.

/// A `FILETIME` as one 64-bit value.
fn file_time(time: FILETIME) -> FileTime {
    let high: u64 = u64::from(time.dwHighDateTime) << 32;

    FileTime(high | u64::from(time.dwLowDateTime))
} // End of fn file_time.

/// `Ok` for `ERROR_SUCCESS`, else the error for `path`.
fn check(status: WIN32_ERROR, path: &Path) -> Result<(), OsError> {
    let is_success = status == ERROR_SUCCESS;

    if is_success {
        Ok(())
    } else {
        Err(from_win32(
            OsOperation::QueryFilesInUse,
            OsTarget::Path(path.to_path_buf()),
            status.0,
        ))
    } // End of if is_success.
} // End of fn check.

/// A `QueryFilesInUse` error of `kind` for `path`.
fn in_use_error(path: &Path, kind: OsErrorKind) -> OsError {
    OsError::new(
        OsOperation::QueryFilesInUse,
        OsTarget::Path(path.to_path_buf()),
        kind,
    )
} // End of fn in_use_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_always_grows_and_is_bounded() {
        let path = Path::new(r"D:\x");

        assert_eq!(next_capacity(8, 3, path).unwrap(), 16);
        assert_eq!(next_capacity(8, 40, path).unwrap(), 40);
        assert!(next_capacity(8, MAX_CAPACITY + 1, path).is_err());
    } // End of fn capacity_always_grows_and_is_bounded.

    #[test]
    fn relative_paths_are_refused() {
        let cancel = CancelToken::new();
        let result = WindowsInUse::new().users_of(Path::new("relative.txt"), &cancel);

        assert!(result.is_err());
    } // End of fn relative_paths_are_refused.
} // End of mod tests.
