//! COM helpers shared by the shell-based modules: a per-call apartment guard and an owned
//! `CoTaskMemAlloc` string.

use std::ffi::OsString;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStringExt;

use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{
    COINIT, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree,
    CoUninitialize,
};
use windows::core::PWSTR;

/// The apartment the shell operations ask for: single-threaded, without OLE 1 DDE.
const APARTMENT_FLAGS: COINIT = COINIT(COINIT_APARTMENTTHREADED.0 | COINIT_DISABLE_OLE1DDE.0);

/// Keeps COM initialized on the current thread while it lives.
///
/// When the thread already belongs to an apartment of another kind, the guard joins it and
/// does not uninitialize; otherwise every successful `CoInitializeEx` (including `S_FALSE`) is
/// balanced by one `CoUninitialize` in `Drop`. Create it before any COM object and let it drop
/// after them.
#[derive(Debug)]
pub(crate) struct ComApartment {
    /// True when this guard's `CoInitializeEx` succeeded and must be balanced.
    must_uninitialize: bool,
    /// COM apartments are per thread, so the guard is neither `Send` nor `Sync`.
    _thread_bound: PhantomData<*const ()>,
} // End of struct ComApartment.

impl ComApartment {
    /// Enters a single-threaded apartment, or joins the thread's existing apartment.
    ///
    /// # Errors
    ///
    /// The `windows` error of `CoInitializeEx`, other than "already in another apartment".
    pub(crate) fn enter() -> windows::core::Result<Self> {
        // SAFETY: the reserved pointer is null and the flags are valid; a success is balanced
        // by `CoUninitialize` in `Drop` on this same thread (the guard is not `Send`).
        let hresult = unsafe { CoInitializeEx(None, APARTMENT_FLAGS) };
        let is_other_apartment = hresult == RPC_E_CHANGED_MODE;

        if is_other_apartment {
            return Ok(Self {
                must_uninitialize: false,
                _thread_bound: PhantomData,
            });
        } // End of if is_other_apartment.

        hresult.ok()?;
        Ok(Self {
            must_uninitialize: true,
            _thread_bound: PhantomData,
        })
    } // End of fn enter.
} // End of impl ComApartment.

impl Drop for ComApartment {
    fn drop(&mut self) {
        let must_uninitialize = self.must_uninitialize;

        if must_uninitialize {
            // SAFETY: balances the successful `CoInitializeEx` of `enter` on the same thread;
            // every COM object made under the guard was dropped before it.
            unsafe { CoUninitialize() };
        } // End of if must_uninitialize.
    } // End of fn drop.
} // End of impl Drop for ComApartment.

/// Owns a NUL-terminated UTF-16 string allocated with `CoTaskMemAlloc` (a shell out-string)
/// and frees it with `CoTaskMemFree` exactly once.
#[derive(Debug)]
pub(crate) struct CoTaskString(PWSTR);

impl CoTaskString {
    /// Takes ownership of `text`.
    ///
    /// # Safety
    ///
    /// `text` must be null or a NUL-terminated string allocated with `CoTaskMemAlloc` that
    /// nothing else frees or uses after this value drops.
    pub(crate) unsafe fn new(text: PWSTR) -> Self {
        Self(text)
    } // End of fn new.

    /// The string's UTF-16 units as an `OsString` (lossless); empty when null.
    pub(crate) fn to_os_string(&self) -> OsString {
        let is_null = self.0.is_null();

        if is_null {
            return OsString::new();
        } // End of if is_null.

        // SAFETY: the pointer is non-null and NUL-terminated (the `new` contract) and stays
        // valid while `self` lives; the slice does not outlive this call.
        let units: &[u16] = unsafe { self.0.as_wide() };

        OsString::from_wide(units)
    } // End of fn to_os_string.
} // End of impl CoTaskString.

impl Drop for CoTaskString {
    fn drop(&mut self) {
        let pointer = self.0.0.cast_const().cast::<core::ffi::c_void>();

        // SAFETY: the pointer came from `CoTaskMemAlloc` and is owned only here (the `new`
        // contract); `drop` runs once; `CoTaskMemFree` accepts null.
        unsafe { CoTaskMemFree(Some(pointer)) };
    } // End of fn drop.
} // End of impl Drop for CoTaskString.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_apartment_can_be_entered_twice_on_one_thread() {
        let first = ComApartment::enter().unwrap();
        let second = ComApartment::enter().unwrap();

        drop(second);
        drop(first);
    } // End of fn com_apartment_can_be_entered_twice_on_one_thread.

    #[test]
    fn a_null_co_task_string_reads_as_empty() {
        // SAFETY: a null pointer is allowed by the contract and freeing null is a no-op.
        let text = unsafe { CoTaskString::new(PWSTR::null()) };

        assert!(text.to_os_string().is_empty());
    } // End of fn a_null_co_task_string_reads_as_empty.
} // End of mod tests.
