//! A small safe registry wrapper shared by [`crate::startup`] and [`crate::software`]:
//! open a key with the least access (`KEY_READ`, or `KEY_QUERY_VALUE | KEY_SET_VALUE` for the one
//! write path), list subkey and value names, read raw values, write or delete one binary value.
//! Keys close in `Drop`; names and strings stay [`WideText`] (exact UTF-16 units). Opening a
//! key and every write are crate-internal; the only public write is
//! [`set_test_binary_value`], limited to keys below `HKCU\Software\CandorTest\`.
//!
//! Names and paths holding a NUL unit are refused with `InvalidData` (a NUL would end the name
//! early and address another key or value). Value data is capped at [`MAX_VALUE_BYTES`]; a
//! buffer that is too small is grown a bounded number of times.

use candor_os::{
    OsError, OsErrorKind, OsOperation, OsTarget, RegistryHive, RegistryView, WideText,
};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SAM_FLAGS, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::error::from_win32;

/// The largest value data Candor reads or writes (registry values above it are refused).
pub const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// The longest key name (255 units) plus its NUL.
const MAX_KEY_NAME_UNITS: usize = 256;

/// The longest value name (16,383 units) plus its NUL.
const MAX_VALUE_NAME_UNITS: usize = 16_384;

/// The first data buffer size for a value read.
const INITIAL_VALUE_BYTES: usize = 512;

/// How many times a too-small data buffer is grown before the read gives up.
const MAX_GROW_ATTEMPTS: u32 = 8;

/// The access a key is opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegAccess {
    /// `KEY_READ` (query values, enumerate subkeys).
    Read,
    /// `KEY_QUERY_VALUE | KEY_SET_VALUE` (the `StartupApproved` write path only).
    ReadWriteValues,
} // End of enum RegAccess.

/// One raw value: its `REG_*` type and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValue {
    /// The `REG_*` type.
    pub kind: u32,
    /// The data bytes.
    pub data: Vec<u8>,
} // End of struct RegValue.

/// An open registry key, closed in `Drop`.
#[derive(Debug)]
pub struct RegKey {
    /// The open key handle, owned by this value.
    key: HKEY,
    /// The path, for error targets.
    display: String,
} // End of struct RegKey.

// SAFETY: a registry key handle may be used and closed from any thread; this type gives no
// access to memory behind it and closes it once, in `drop`.
unsafe impl Send for RegKey {}

// SAFETY: shared references only pass the handle value to registry calls, which synchronize
// their own state.
unsafe impl Sync for RegKey {}

impl RegKey {
    /// Opens `path` under `hive` through `view`; `Ok(None)` when the key does not exist.
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation` and an [`OsTarget::Registry`] target: `InvalidData` for a
    /// path holding a NUL unit, else the registry error (`AccessDenied`, ...).
    pub(crate) fn open(
        hive: RegistryHive,
        view: RegistryView,
        path: &WideText,
        access: RegAccess,
        operation: OsOperation,
    ) -> Result<Option<Self>, OsError> {
        let display: String = key_display(hive, path);
        let Some(subkey) = to_nul_units(path) else {
            return Err(invalid_data(operation, &display));
        }; // End of let-else subkey.
        let desired: REG_SAM_FLAGS = open_flags(access, view);
        let mut key = HKEY::default();

        // SAFETY: `subkey` is a NUL-terminated path alive for the call; the root is a
        // predefined key; `key` is a valid out pointer.
        let status: WIN32_ERROR = unsafe {
            RegOpenKeyExW(
                hive_root(hive),
                PCWSTR(subkey.as_ptr()),
                None,
                desired,
                &raw mut key,
            )
        };

        if is_missing(status) {
            return Ok(None);
        } // End of if is_missing.

        check(status, operation, &display)?;

        // SAFETY: RegOpenKeyExW just succeeded, so `key` is an open key owned by nothing else.
        let opened: Self = unsafe { Self::from_raw(key, display) };

        Ok(Some(opened))
    } // End of fn open.

    /// Takes ownership of an open key.
    ///
    /// # Safety
    ///
    /// `key` must be a key handle just opened or created for the caller (never a predefined
    /// root such as `HKEY_LOCAL_MACHINE`) that nothing else closes: this value closes it.
    pub(crate) unsafe fn from_raw(key: HKEY, display: String) -> Self {
        Self { key, display }
    } // End of fn from_raw.

    /// The names of the direct subkeys.
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation`.
    pub fn subkey_names(&self, operation: OsOperation) -> Result<Vec<WideText>, OsError> {
        let mut names: Vec<WideText> = Vec::new();
        let mut index: u32 = 0;

        loop {
            let mut buffer = [0_u16; MAX_KEY_NAME_UNITS];
            let mut length: u32 = units_capacity(&buffer);

            // SAFETY: `buffer` holds `length` units; every other optional pointer is null.
            let status: WIN32_ERROR = unsafe {
                RegEnumKeyExW(
                    self.key,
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

            check(status, operation, &self.display)?;

            let name: WideText = exact_units(&buffer, length);

            names.push(name);
            index = index.saturating_add(1);
        } // End of loop index.
    } // End of fn subkey_names.

    /// Every value as (name, raw value).
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation`: `InvalidData` for a value larger than
    /// [`MAX_VALUE_BYTES`], else the registry error.
    pub fn values(&self, operation: OsOperation) -> Result<Vec<(WideText, RegValue)>, OsError> {
        let mut values: Vec<(WideText, RegValue)> = Vec::new();
        let mut data: Vec<u8> = vec![0; INITIAL_VALUE_BYTES];
        let mut index: u32 = 0;

        loop {
            let Some(entry) = self.value_at(index, &mut data, operation)? else {
                break Ok(values);
            }; // End of let-else entry.

            values.push(entry);
            index = index.saturating_add(1);
        } // End of loop index.
    } // End of fn values.

    /// The value at enumeration `index`, growing `data` while it is too small; `None` after
    /// the last value.
    fn value_at(
        &self,
        index: u32,
        data: &mut Vec<u8>,
        operation: OsOperation,
    ) -> Result<Option<(WideText, RegValue)>, OsError> {
        let mut name = vec![0_u16; MAX_VALUE_NAME_UNITS];
        let mut attempt: u32 = 0;

        loop {
            let mut name_length: u32 = units_capacity(&name);
            let mut data_length: u32 = byte_capacity(data, operation, &self.display)?;
            let mut kind: u32 = 0;

            // SAFETY: `name` holds `name_length` units and `data` holds `data_length` bytes,
            // both alive for the call; `kind` is a valid out pointer.
            let status: WIN32_ERROR = unsafe {
                RegEnumValueW(
                    self.key,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &raw mut name_length,
                    None,
                    Some(&raw mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&raw mut data_length),
                )
            };

            if status == ERROR_NO_MORE_ITEMS {
                break Ok(None);
            } // End of if status.

            if status == ERROR_MORE_DATA {
                attempt = attempt.saturating_add(1);
                self.grow(data, data_length, attempt, operation)?;
                continue;
            } // End of if status.

            check(status, operation, &self.display)?;

            let value_name: WideText = exact_units(&name, name_length);
            let value: RegValue = raw_value(kind, data, data_length);

            break Ok(Some((value_name, value)));
        } // End of loop attempt.
    } // End of fn value_at.

    /// One value; `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation`: `InvalidData` for a name holding a NUL unit or a value
    /// larger than [`MAX_VALUE_BYTES`], else the registry error.
    pub fn value(
        &self,
        name: &WideText,
        operation: OsOperation,
    ) -> Result<Option<RegValue>, OsError> {
        let Some(value_name) = to_nul_units(name) else {
            return Err(invalid_data(operation, &self.display));
        }; // End of let-else value_name.
        let mut data: Vec<u8> = vec![0; INITIAL_VALUE_BYTES];
        let mut attempt: u32 = 0;

        loop {
            let mut data_length: u32 = byte_capacity(&data, operation, &self.display)?;
            let mut kind = REG_VALUE_TYPE::default();

            // SAFETY: `value_name` is NUL-terminated and `data` holds `data_length` bytes, both
            // alive for the call; `kind` is a valid out pointer.
            let status: WIN32_ERROR = unsafe {
                RegQueryValueExW(
                    self.key,
                    PCWSTR(value_name.as_ptr()),
                    None,
                    Some(&raw mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&raw mut data_length),
                )
            };

            if is_missing(status) {
                break Ok(None);
            } // End of if is_missing.

            if status == ERROR_MORE_DATA {
                attempt = attempt.saturating_add(1);
                self.grow(&mut data, data_length, attempt, operation)?;
                continue;
            } // End of if status.

            check(status, operation, &self.display)?;

            let value: RegValue = raw_value(kind.0, &data, data_length);

            break Ok(Some(value));
        } // End of loop attempt.
    } // End of fn value.

    /// Grows `data` to the size the registry reported (at least double), or fails after
    /// [`MAX_GROW_ATTEMPTS`] or above [`MAX_VALUE_BYTES`].
    fn grow(
        &self,
        data: &mut Vec<u8>,
        reported: u32,
        attempt: u32,
        operation: OsOperation,
    ) -> Result<(), OsError> {
        let is_exhausted = attempt > MAX_GROW_ATTEMPTS;
        let next: Option<usize> = next_capacity(data.len(), reported).filter(|_| !is_exhausted);

        let Some(size) = next else {
            return Err(invalid_data(operation, &self.display));
        }; // End of let-else size.

        data.resize(size, 0);
        Ok(())
    } // End of fn grow.

    /// Writes one `REG_BINARY` value.
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation`: `InvalidData` for a name holding a NUL unit or data
    /// larger than [`MAX_VALUE_BYTES`], else the registry error.
    pub(crate) fn set_binary(
        &self,
        name: &WideText,
        data: &[u8],
        operation: OsOperation,
    ) -> Result<(), OsError> {
        let is_too_large = data.len() > MAX_VALUE_BYTES;
        let value_name: Option<Vec<u16>> = to_nul_units(name);

        let Some(value_name) = value_name.filter(|_| !is_too_large) else {
            return Err(invalid_data(operation, &self.display));
        }; // End of let-else value_name.

        // SAFETY: `value_name` is NUL-terminated and alive for the call; the wrapper passes
        // the slice and its length (at most MAX_VALUE_BYTES, so it fits a u32).
        let status: WIN32_ERROR = unsafe {
            RegSetValueExW(
                self.key,
                PCWSTR(value_name.as_ptr()),
                None,
                REG_BINARY,
                Some(data),
            )
        };

        check(status, operation, &self.display)
    } // End of fn set_binary.

    /// Deletes one value; deleting an absent value succeeds.
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation`: `InvalidData` for a name holding a NUL unit, else the
    /// registry error.
    pub(crate) fn delete_value(
        &self,
        name: &WideText,
        operation: OsOperation,
    ) -> Result<(), OsError> {
        let Some(value_name) = to_nul_units(name) else {
            return Err(invalid_data(operation, &self.display));
        }; // End of let-else value_name.

        // SAFETY: `value_name` is NUL-terminated and alive for the call.
        let status: WIN32_ERROR = unsafe { RegDeleteValueW(self.key, PCWSTR(value_name.as_ptr())) };

        if is_missing(status) {
            Ok(())
        } else {
            check(status, operation, &self.display)
        } // End of if is_missing.
    } // End of fn delete_value.
} // End of impl RegKey.

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: the key was opened for this value (the `from_raw` contract) and is closed
        // once, here.
        //
        // Drop cannot report a failure; closing an open key fails only on a bug, and there is
        // nothing left to release either way.
        let _: WIN32_ERROR = unsafe { RegCloseKey(self.key) };
    } // End of fn drop.
} // End of impl Drop for RegKey.

/// Writes one `REG_BINARY` value in an existing key strictly below
/// `HKCU\Software\CandorTest\` (tests only: no other key can be written through this crate's
/// public API).
///
/// # Errors
///
/// [`OsError`] with `operation`: `Unsupported` for a key outside the test prefix (refused
/// before any registry call), `NotFound` when the key does not exist, `InvalidData` for a NUL
/// unit or oversized data, else the registry error.
pub fn set_test_binary_value(
    key: &WideText,
    name: &WideText,
    data: &[u8],
    operation: OsOperation,
) -> Result<(), OsError> {
    let display: String = key_display(RegistryHive::CurrentUser, key);
    let is_test_key = crate::startup::is_under_test_prefix(key);

    if !is_test_key {
        return Err(OsError::new(
            operation,
            OsTarget::Registry(display),
            OsErrorKind::Unsupported,
        ));
    } // End of if not is_test_key.

    let opened: Option<RegKey> = RegKey::open(
        RegistryHive::CurrentUser,
        RegistryView::Native,
        key,
        RegAccess::ReadWriteValues,
        operation,
    )?;
    let Some(test_key) = opened else {
        return Err(OsError::new(
            operation,
            OsTarget::Registry(display),
            OsErrorKind::NotFound,
        ));
    }; // End of let-else test_key.

    test_key.set_binary(name, data, operation)
} // End of fn set_test_binary_value.

/// A `REG_SZ` or `REG_EXPAND_SZ` value's text: the UTF-16 units up to the first NUL; `None`
/// for other types or an odd byte count.
#[must_use]
pub fn value_text(value: &RegValue) -> Option<WideText> {
    let is_text = value.kind == REG_SZ.0 || value.kind == REG_EXPAND_SZ.0;
    let is_even = value.data.len().is_multiple_of(2);

    if !(is_text && is_even) {
        return None;
    } // End of if not text.

    let (pairs, _rest) = value.data.as_chunks::<2>();
    let units: Vec<u16> = pairs
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();

    Some(WideText::from_units(units))
} // End of fn value_text.

/// A `REG_DWORD` value; `None` for other types or lengths.
#[must_use]
pub fn value_dword(value: &RegValue) -> Option<u32> {
    let is_dword = value.kind == REG_DWORD.0;
    let bytes: Option<[u8; 4]> = <[u8; 4]>::try_from(value.data.as_slice()).ok();

    bytes.filter(|_| is_dword).map(u32::from_le_bytes)
} // End of fn value_dword.

/// The `samDesired` flags for `access` through `view`.
#[must_use]
pub(crate) fn open_flags(access: RegAccess, view: RegistryView) -> REG_SAM_FLAGS {
    let rights: REG_SAM_FLAGS = match access {
        RegAccess::Read => KEY_READ,
        RegAccess::ReadWriteValues => KEY_QUERY_VALUE | KEY_SET_VALUE,
    }; // End of match access.

    rights | view_flag(view)
} // End of fn open_flags.

/// The WOW64 view flag of `view`.
#[must_use]
pub(crate) fn view_flag(view: RegistryView) -> REG_SAM_FLAGS {
    match view {
        RegistryView::Native => KEY_WOW64_64KEY,
        RegistryView::Wow6432 => KEY_WOW64_32KEY,
    } // End of match view.
} // End of fn view_flag.

/// The predefined root key of `hive`.
fn hive_root(hive: RegistryHive) -> HKEY {
    match hive {
        RegistryHive::CurrentUser => HKEY_CURRENT_USER,
        RegistryHive::LocalMachine => HKEY_LOCAL_MACHINE,
    } // End of match hive.
} // End of fn hive_root.

/// `HKCU\path` or `HKLM\path`, for error targets (display only).
#[must_use]
pub(crate) fn key_display(hive: RegistryHive, path: &WideText) -> String {
    let root: &str = match hive {
        RegistryHive::CurrentUser => "HKCU",
        RegistryHive::LocalMachine => "HKLM",
    }; // End of match hive.

    format!("{root}\\{path}")
} // End of fn key_display.

/// `text` plus a terminating NUL; `None` when `text` already holds a NUL unit.
#[must_use]
pub(crate) fn to_nul_units(text: &WideText) -> Option<Vec<u16>> {
    let has_nul = text.units().contains(&0);

    if has_nul {
        return None;
    } // End of if has_nul.

    let mut units: Vec<u16> = Vec::with_capacity(text.units().len().saturating_add(1));

    units.extend_from_slice(text.units());
    units.push(0);
    Some(units)
} // End of fn to_nul_units.

/// The first `length` units of `buffer` (clamped to the buffer), exactly.
fn exact_units(buffer: &[u16], length: u32) -> WideText {
    let count: usize = usize::try_from(length)
        .unwrap_or(usize::MAX)
        .min(buffer.len());
    let units: &[u16] = buffer.get(..count).unwrap_or(buffer);

    WideText::from_units(units.to_vec())
} // End of fn exact_units.

/// A value of `kind` holding the first `length` bytes of `data` (clamped to the buffer).
fn raw_value(kind: u32, data: &[u8], length: u32) -> RegValue {
    let count: usize = usize::try_from(length)
        .unwrap_or(usize::MAX)
        .min(data.len());
    let bytes: &[u8] = data.get(..count).unwrap_or(data);

    RegValue {
        kind,
        data: bytes.to_vec(),
    }
} // End of fn raw_value.

/// The next data buffer size: the reported size, at least double the current one; `None`
/// above [`MAX_VALUE_BYTES`].
#[must_use]
pub(crate) fn next_capacity(current: usize, reported: u32) -> Option<usize> {
    let reported_size: usize = usize::try_from(reported).unwrap_or(usize::MAX);
    let wanted: usize = reported_size.max(current.saturating_mul(2)).max(1);
    let fits = wanted <= MAX_VALUE_BYTES;

    fits.then_some(wanted)
} // End of fn next_capacity.

/// The unit capacity of a name buffer as the `u32` the registry calls take.
fn units_capacity(buffer: &[u16]) -> u32 {
    // The name buffers are at most MAX_VALUE_NAME_UNITS long, so this always fits.
    u32::try_from(buffer.len()).unwrap_or(0)
} // End of fn units_capacity.

/// The byte capacity of a data buffer as a `u32`, refusing a buffer that does not fit.
fn byte_capacity(data: &[u8], operation: OsOperation, display: &str) -> Result<u32, OsError> {
    u32::try_from(data.len()).map_err(|_| invalid_data(operation, display))
} // End of fn byte_capacity.

/// True for the statuses that mean "the key or value does not exist".
fn is_missing(status: WIN32_ERROR) -> bool {
    status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND
} // End of fn is_missing.

/// `Ok` for `ERROR_SUCCESS`, else the mapped [`OsError`].
fn check(status: WIN32_ERROR, operation: OsOperation, display: &str) -> Result<(), OsError> {
    let is_success = status == ERROR_SUCCESS;

    if is_success {
        Ok(())
    } else {
        Err(from_win32(operation, registry_target(display), status.0))
    } // End of if is_success.
} // End of fn check.

/// An `InvalidData` error for the key `display`.
fn invalid_data(operation: OsOperation, display: &str) -> OsError {
    OsError::new(
        operation,
        registry_target(display),
        OsErrorKind::InvalidData,
    )
} // End of fn invalid_data.

/// The error target for the key `display`.
fn registry_target(display: &str) -> OsTarget {
    OsTarget::Registry(display.to_owned())
} // End of fn registry_target.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_write_refuses_every_key_outside_the_test_prefix() {
        for key in [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\CandorTest",
            r"Software\CandorTestX\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ] {
            let error = set_test_binary_value(
                &WideText::from_str_units(key),
                &WideText::from_str_units("CandorNeverWritten"),
                &[1],
                OsOperation::WriteStartupApproved,
            )
            .unwrap_err();

            assert_eq!(error.kind(), OsErrorKind::Unsupported, "{key}");
        } // End of for key.
    } // End of fn the_public_write_refuses_every_key_outside_the_test_prefix.

    fn text_value(kind: u32, units: &[u16]) -> RegValue {
        let data: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();

        RegValue { kind, data }
    } // End of fn text_value.

    #[test]
    fn value_text_stops_at_the_first_nul_and_keeps_unpaired_surrogates() {
        let value = text_value(REG_SZ.0, &[0x41, 0xD800, 0x42, 0, 0x43, 0]);

        assert_eq!(
            value_text(&value),
            Some(WideText::from_units(vec![0x41, 0xD800, 0x42]))
        );
    } // End of fn value_text_stops_at_the_first_nul_and_keeps_unpaired_surrogates.

    #[test]
    fn value_text_reads_expand_sz_without_a_nul() {
        let value = text_value(REG_EXPAND_SZ.0, &[0x25, 0x41, 0x25]);

        assert_eq!(value_text(&value), Some(WideText::from("%A%")));
    } // End of fn value_text_reads_expand_sz_without_a_nul.

    #[test]
    fn value_text_refuses_other_types_and_odd_lengths() {
        let binary = text_value(REG_BINARY.0, &[0x41]);
        let odd = RegValue {
            kind: REG_SZ.0,
            data: vec![0x41, 0, 0x42],
        };

        assert_eq!(value_text(&binary), None);
        assert_eq!(value_text(&odd), None);
    } // End of fn value_text_refuses_other_types_and_odd_lengths.

    #[test]
    fn value_dword_needs_the_type_and_four_bytes() {
        let dword = RegValue {
            kind: REG_DWORD.0,
            data: vec![0x02, 0, 0, 0x80],
        };
        let short = RegValue {
            kind: REG_DWORD.0,
            data: vec![0x02, 0],
        };
        let binary = RegValue {
            kind: REG_BINARY.0,
            data: vec![0x02, 0, 0, 0],
        };

        assert_eq!(value_dword(&dword), Some(0x8000_0002));
        assert_eq!(value_dword(&short), None);
        assert_eq!(value_dword(&binary), None);
    } // End of fn value_dword_needs_the_type_and_four_bytes.

    #[test]
    fn view_flags_select_the_wow64_view() {
        assert_eq!(view_flag(RegistryView::Native), KEY_WOW64_64KEY);
        assert_eq!(view_flag(RegistryView::Wow6432), KEY_WOW64_32KEY);
        assert_eq!(
            open_flags(RegAccess::Read, RegistryView::Wow6432),
            KEY_READ | KEY_WOW64_32KEY
        );
        assert_eq!(
            open_flags(RegAccess::ReadWriteValues, RegistryView::Native),
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY
        );
    } // End of fn view_flags_select_the_wow64_view.

    #[test]
    fn write_access_never_includes_key_creation_or_deletion() {
        let flags: REG_SAM_FLAGS = open_flags(RegAccess::ReadWriteValues, RegistryView::Native);
        let create_sub_key: u32 = 0x0004;
        let delete: u32 = 0x0001_0000;

        assert_eq!(flags.0 & create_sub_key, 0);
        assert_eq!(flags.0 & delete, 0);
    } // End of fn write_access_never_includes_key_creation_or_deletion.

    #[test]
    fn nul_units_are_refused_in_names() {
        let with_nul = WideText::from_units(vec![0x41, 0, 0x42]);

        assert_eq!(to_nul_units(&with_nul), None);
        assert_eq!(
            to_nul_units(&WideText::from("ab")),
            Some(vec![0x61, 0x62, 0])
        );
    } // End of fn nul_units_are_refused_in_names.

    #[test]
    fn capacity_grows_to_the_reported_size_and_stops_at_the_cap() {
        assert_eq!(next_capacity(512, 4096), Some(4096));
        assert_eq!(next_capacity(512, 100), Some(1024));

        let over: u32 = u32::try_from(MAX_VALUE_BYTES + 1).unwrap();

        assert_eq!(next_capacity(512, over), None);
        assert_eq!(next_capacity(MAX_VALUE_BYTES, 0), None);
    } // End of fn capacity_grows_to_the_reported_size_and_stops_at_the_cap.

    #[test]
    fn key_display_names_the_hive() {
        let path = WideText::from(r"Software\CandorTest");

        assert_eq!(
            key_display(RegistryHive::CurrentUser, &path),
            r"HKCU\Software\CandorTest"
        );
    } // End of fn key_display_names_the_hive.

    #[test]
    fn a_missing_key_opens_as_none() {
        let path = WideText::from(r"Software\CandorTest\SurelyMissing-7F3A\Nope");
        let opened = RegKey::open(
            RegistryHive::CurrentUser,
            RegistryView::Native,
            &path,
            RegAccess::Read,
            OsOperation::ListStartupEntries,
        )
        .unwrap();

        assert!(opened.is_none());
    } // End of fn a_missing_key_opens_as_none.

    #[test]
    fn a_path_with_a_nul_is_refused_before_opening() {
        let path = WideText::from_units(vec![0x53, 0, 0x54]);
        let error = RegKey::open(
            RegistryHive::CurrentUser,
            RegistryView::Native,
            &path,
            RegAccess::Read,
            OsOperation::ListStartupEntries,
        )
        .unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::InvalidData);
    } // End of fn a_path_with_a_nul_is_refused_before_opening.
} // End of mod tests.
