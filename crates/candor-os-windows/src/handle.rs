//! An owned kernel handle that closes itself in `Drop`.

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// Owns one kernel handle (file, process, event, job) and closes it exactly once on drop.
///
/// Null, `INVALID_HANDLE_VALUE` and every pseudo-handle (the current process, thread and token
/// values -1 to -6) are refused at construction, so a pseudo-handle is never closed.
#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

/// The most negative pseudo-handle value Windows defines (current thread effective token is
/// -6); -1 to -6 are never real handles.
const LOWEST_PSEUDO_HANDLE: isize = -6;

impl OwnedHandle {
    /// Takes ownership of `handle`; `None` for null, `INVALID_HANDLE_VALUE` or a pseudo-handle.
    ///
    /// # Safety
    ///
    /// `handle` must be a handle the caller owns (for example just returned by a Win32 create
    /// or open call) and that nothing else closes or keeps using after this value drops: the
    /// value closes it on drop.
    #[must_use]
    pub(crate) unsafe fn new(handle: HANDLE) -> Option<Self> {
        let value: isize = handle.0 as isize;
        let is_null = handle.0.is_null();
        let is_pseudo = (LOWEST_PSEUDO_HANDLE..=-1).contains(&value);
        let is_unusable = is_null || is_pseudo || handle.is_invalid();

        if is_unusable {
            None
        } else {
            Some(Self(handle))
        }
    } // End of fn new.

    /// The raw handle, for passing to Win32 calls. It stays owned by `self`.
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.0
    } // End of fn raw.
} // End of impl OwnedHandle.

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid handle owned only by this value (checked in `new`), and
        // `drop` runs once, so it is closed exactly once.
        let closed = unsafe { CloseHandle(self.0) };

        // Drop cannot report an error; closing a valid owned handle fails only on a bug, and
        // there is nothing left to release either way.
        drop(closed);
    } // End of fn drop.
} // End of impl Drop for OwnedHandle.

// SAFETY: a kernel handle is a process-wide value that any thread may use or close; this type
// gives no access to memory behind the handle, and closing happens once, in `drop`.
unsafe impl Send for OwnedHandle {}

// SAFETY: shared references only copy the handle value out through `raw`; Win32 objects
// synchronize their own state, so concurrent calls through one handle are sound.
unsafe impl Sync for OwnedHandle {}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::System::Threading::CreateEventW;

    fn is_refused(handle: HANDLE) -> bool {
        // SAFETY: the tests pass only values that are not real handles; `new` refuses them,
        // so nothing is ever closed.
        let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(handle) };

        owned.is_none()
    } // End of fn is_refused.

    #[test]
    fn null_invalid_and_pseudo_handles_are_refused() {
        assert!(is_refused(HANDLE::default()));
        assert!(is_refused(INVALID_HANDLE_VALUE));
        assert!(is_refused(HANDLE(-2_isize as *mut core::ffi::c_void)));
        assert!(is_refused(HANDLE(-6_isize as *mut core::ffi::c_void)));
    } // End of fn null_invalid_and_pseudo_handles_are_refused.

    #[test]
    fn a_real_handle_is_owned_and_closed() {
        // SAFETY: all-default arguments create an unnamed event with default security.
        let created = unsafe { CreateEventW(None, true, false, None) };
        let handle: HANDLE = created.unwrap();
        // SAFETY: the event was just created here and is owned by nothing else.
        let owned = unsafe { OwnedHandle::new(handle) }.unwrap();

        assert_eq!(owned.raw(), handle);
        drop(owned);
    } // End of fn a_real_handle_is_owned_and_closed.
} // End of mod tests.
