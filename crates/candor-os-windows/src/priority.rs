//! Background priority for scans: a guard that enters background processing mode (or lowers
//! the thread priority) and restores the previous mode when dropped.
//!
//! Background mode lowers CPU, I/O and memory priority together (`SetPriorityClass` with
//! `PROCESS_MODE_BACKGROUND_BEGIN`, or `SetThreadPriority` with
//! `THREAD_MODE_BACKGROUND_BEGIN`). Per plan A.3.6 the command line may use the process
//! scope; a program with a window must use the thread scope on its scanner threads only.

use std::marker::PhantomData;

use candor_os::{OsError, OsOperation, OsTarget};
use windows::Win32::Foundation::{
    ERROR_PROCESS_MODE_ALREADY_BACKGROUND, ERROR_THREAD_MODE_ALREADY_BACKGROUND,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, PROCESS_MODE_BACKGROUND_BEGIN,
    PROCESS_MODE_BACKGROUND_END, SetPriorityClass, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
    THREAD_MODE_BACKGROUND_END,
};

use crate::error::{from_windows, win32_from_hresult};

/// What a [`BackgroundPriority`] guard lowered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PriorityScope {
    /// The whole process (command line only).
    Process,
    /// The thread that created the guard.
    CurrentThread,
} // End of enum PriorityScope.

/// Keeps the process or the current thread in background mode until dropped.
///
/// The guard is neither `Send` nor `Sync`: thread mode must end on the thread that began it.
/// When background mode was already on, the guard does not own it and leaves it on at drop.
#[derive(Debug)]
#[must_use = "background mode ends as soon as the guard is dropped"]
pub struct BackgroundPriority {
    /// What was lowered.
    scope: PriorityScope,
    /// True when this guard turned background mode on (and so turns it off).
    owns_mode: bool,
    /// Pins the guard to its thread.
    _not_send: PhantomData<*const ()>,
} // End of struct BackgroundPriority.

impl BackgroundPriority {
    /// Puts the whole process in background mode.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `SetPriority` when Windows refuses the change.
    pub fn enter_process() -> Result<Self, OsError> {
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: the pseudo-handle names this process, which may change its own priority.
        let entered = unsafe { SetPriorityClass(process, PROCESS_MODE_BACKGROUND_BEGIN) };

        Self::from_result(PriorityScope::Process, entered)
    } // End of fn enter_process.

    /// Puts the calling thread in background mode.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `SetPriority` when Windows refuses the change.
    pub fn enter_current_thread() -> Result<Self, OsError> {
        // SAFETY: GetCurrentThread returns a pseudo-handle that needs no closing.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: the pseudo-handle names the calling thread, which may change its own priority.
        let entered = unsafe { SetThreadPriority(thread, THREAD_MODE_BACKGROUND_BEGIN) };

        Self::from_result(PriorityScope::CurrentThread, entered)
    } // End of fn enter_current_thread.

    /// What this guard lowered.
    #[must_use]
    pub fn scope(&self) -> PriorityScope {
        self.scope
    } // End of fn scope.

    /// True when this guard turned background mode on and will turn it off when dropped.
    #[must_use]
    pub fn owns_mode(&self) -> bool {
        self.owns_mode
    } // End of fn owns_mode.

    /// Builds the guard from the begin call; "already in background" is a non-owning guard.
    fn from_result(
        scope: PriorityScope,
        entered: windows::core::Result<()>,
    ) -> Result<Self, OsError> {
        let owns_mode: bool = match entered {
            Ok(()) => true,
            Err(error) if is_already_background(&error) => false,
            Err(error) => {
                return Err(from_windows(
                    OsOperation::SetPriority,
                    OsTarget::System,
                    &error,
                ));
            }
        }; // End of match entered.

        Ok(Self {
            scope,
            owns_mode,
            _not_send: PhantomData,
        })
    } // End of fn from_result.
} // End of impl BackgroundPriority.

impl Drop for BackgroundPriority {
    fn drop(&mut self) {
        let is_borrowed_mode = !self.owns_mode;

        if is_borrowed_mode {
            return;
        } // End of if is_borrowed_mode.

        let ended: windows::core::Result<()> = match self.scope {
            PriorityScope::Process => end_process_mode(),
            PriorityScope::CurrentThread => end_thread_mode(),
        }; // End of match scope.

        // Drop cannot report an error; ending a mode this guard began fails only on a bug.
        drop(ended);
    } // End of fn drop.
} // End of impl Drop for BackgroundPriority.

/// Ends process background mode.
fn end_process_mode() -> windows::core::Result<()> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo-handle names this process, which may change its own priority.
    unsafe { SetPriorityClass(process, PROCESS_MODE_BACKGROUND_END) }
} // End of fn end_process_mode.

/// Ends thread background mode on the calling thread.
fn end_thread_mode() -> windows::core::Result<()> {
    // SAFETY: GetCurrentThread returns a pseudo-handle that needs no closing.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: the pseudo-handle names the calling thread, which may change its own priority.
    unsafe { SetThreadPriority(thread, THREAD_MODE_BACKGROUND_END) }
} // End of fn end_thread_mode.

/// True for the "already in background mode" codes of the process and thread scopes.
fn is_already_background(error: &windows::core::Error) -> bool {
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let is_process_code = code == Some(ERROR_PROCESS_MODE_ALREADY_BACKGROUND.0);
    let is_thread_code = code == Some(ERROR_THREAD_MODE_ALREADY_BACKGROUND.0);

    is_process_code || is_thread_code
} // End of fn is_already_background.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_mode_is_entered_and_a_nested_guard_does_not_own_it() {
        let outer = BackgroundPriority::enter_current_thread().unwrap();
        let inner = BackgroundPriority::enter_current_thread().unwrap();

        assert_eq!(outer.scope(), PriorityScope::CurrentThread);
        assert!(outer.owns_mode());
        assert!(!inner.owns_mode());
        drop(inner);
        drop(outer);

        let again = BackgroundPriority::enter_current_thread().unwrap();
        assert!(again.owns_mode());
    } // End of fn thread_mode_is_entered_and_a_nested_guard_does_not_own_it.
} // End of mod tests.
