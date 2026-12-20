//! `WindowsRecycleBin`: sends a path to the Recycle Bin with `ITransferSource::RecycleItem`
//! and reads the bin's usage with `SHQueryRecycleBinW`.
//!
//! `IFileOperation::DeleteItem` is never used in production code: it deletes an item
//! permanently when it cannot recycle it (for example on a network share). `RecycleItem` only
//! recycles and fails otherwise, leaving the item where it is (the approach of the `trash`
//! crate 5.4.2, read as a reference). The item's parent folder gives the transfer source
//! (`BHID_Transfer`), and the Recycle Bin known folder is the destination. COM is entered per
//! call through `ComApartment`.
//!
//! The shell parses ordinary paths, so the path is converted to one (no `\\?\` prefix) and
//! refused when that form could name another item (a trailing dot or space, a stream colon,
//! a reserved device name).

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, Prefix};

use candor_os::{OsError, OsErrorKind, OsOperation, RecycleBin, RecycleBinUsage};
use windows::Win32::UI::Shell::{
    BHID_Transfer, COPYENGINE_E_RECYCLE_BIN_NOT_FOUND, COPYENGINE_E_RECYCLE_FORCE_NUKE,
    FOLDERID_RecycleBinFolder, IShellItem, ITransferSource, KF_FLAG_DEFAULT,
    SHCreateItemFromParsingName, SHGetKnownFolderItem, SHQUERYRBINFO, SHQueryRecycleBinW,
    TSF_NORMAL,
};
use windows::core::{HRESULT, PCWSTR};

use crate::com::ComApartment;
use crate::error::from_windows;
use crate::walker::path_target;
use crate::wide::to_wide_nul;

/// UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// UTF-16 colon.
const COLON: u16 = 0x3A;

/// Reserved device names, which name a device whatever extension follows.
const DEVICE_NAMES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// Numbered device prefixes (`COM1`..`COM9`, `LPT1`..`LPT9`).
const NUMBERED_DEVICES: [&str; 2] = ["COM", "LPT"];

/// Characters an ordinary path name cannot hold.
const FORBIDDEN_UNITS: [u16; 9] = [0x3C, 0x3E, 0x3A, 0x22, 0x2F, 0x5C, 0x7C, 0x3F, 0x2A];

/// The Windows Recycle Bin.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRecycleBin;

impl WindowsRecycleBin {
    /// Creates the Recycle Bin access.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsRecycleBin.

impl RecycleBin for WindowsRecycleBin {
    fn recycle(&self, path: &Path) -> Result<(), OsError> {
        let operation = OsOperation::RecycleFile;
        let Some(parsing_name) = shell_parsing_name(path) else {
            // An ambiguous name is a property of the path, not of the volume's bin.
            return Err(OsError::new(
                operation,
                path_target(path),
                OsErrorKind::InvalidData,
            ));
        }; // End of let-else parsing_name.
        let to_error = |error: windows::core::Error| recycle_error(path, &error);
        // Declared first so every COM object below drops before the apartment is left.
        let _apartment: ComApartment = ComApartment::enter().map_err(to_error)?;

        recycle_item(&parsing_name).map_err(to_error)
    } // End of fn recycle.

    fn usage(&self, drive_root: &Path) -> Result<RecycleBinUsage, OsError> {
        let root: Vec<u16> = to_wide_nul(drive_root.as_os_str());
        let mut info = SHQUERYRBINFO {
            cbSize: u32::try_from(size_of::<SHQUERYRBINFO>()).unwrap_or(u32::MAX),
            ..SHQUERYRBINFO::default()
        };
        // SAFETY: `root` is NUL-terminated and outlives the call; `info` is a local with
        // `cbSize` set, which the call fills.
        unsafe { SHQueryRecycleBinW(PCWSTR(root.as_ptr()), &raw mut info) }.map_err(|error| {
            from_windows(
                OsOperation::QueryRecycleBin,
                path_target(drive_root),
                &error,
            )
        })?;

        Ok(RecycleBinUsage {
            bytes: u64::try_from(info.i64Size).unwrap_or(0),
            items: u64::try_from(info.i64NumItems).unwrap_or(0),
        })
    } // End of fn usage.
} // End of impl RecycleBin for WindowsRecycleBin.

/// Recycles the item named by `parsing_name` through its parent folder's transfer source.
fn recycle_item(parsing_name: &[u16]) -> windows::core::Result<()> {
    // SAFETY: the GUID is a static; no token means the current user; COM is initialized by
    // the caller's apartment guard.
    let bin: IShellItem =
        unsafe { SHGetKnownFolderItem(&FOLDERID_RecycleBinFolder, KF_FLAG_DEFAULT, None) }?;
    // SAFETY: `parsing_name` is NUL-terminated and outlives the call; no bind context.
    let item: IShellItem =
        unsafe { SHCreateItemFromParsingName(PCWSTR(parsing_name.as_ptr()), None) }?;
    // SAFETY: `item` is a live shell item.
    let folder: IShellItem = unsafe { item.GetParent() }?;
    // SAFETY: `folder` is a live shell item; BHID_Transfer is a static GUID; no bind context.
    let source: ITransferSource = unsafe { folder.BindToHandler(None, &BHID_Transfer) }?;
    let flags: u32 = u32::try_from(TSF_NORMAL.0).unwrap_or(0);
    // SAFETY: `source`, `item` and `bin` are live COM objects of this apartment.
    let recycled: IShellItem = unsafe { source.RecycleItem(&item, &bin, flags) }?;

    drop(recycled);
    Ok(())
} // End of fn recycle_item.

/// Maps a shell failure of `recycle`: "this volume has no usable Recycle Bin" becomes
/// `Unsupported` (the caller's "no Recycle Bin" skip); everything else keeps its usual mapping.
fn recycle_error(path: &Path, error: &windows::core::Error) -> OsError {
    let hresult: HRESULT = error.code();
    let has_no_bin = is_no_recycle_bin(hresult);

    if has_no_bin {
        return OsError::new(
            OsOperation::RecycleFile,
            path_target(path),
            OsErrorKind::Unsupported,
        )
        .with_code(hresult.0);
    } // End of if has_no_bin.

    from_windows(OsOperation::RecycleFile, path_target(path), error)
} // End of fn recycle_error.

/// True for the copy-engine results meaning the item's volume cannot recycle it: no bin on
/// the volume, or a bin set to delete immediately (`RecycleItem` then fails instead of
/// deleting).
fn is_no_recycle_bin(hresult: HRESULT) -> bool {
    hresult == COPYENGINE_E_RECYCLE_BIN_NOT_FOUND || hresult == COPYENGINE_E_RECYCLE_FORCE_NUKE
} // End of fn is_no_recycle_bin.

/// The ordinary (non-verbatim) NUL-terminated form of an absolute drive or UNC path, or `None`
/// when the shell could read that form as a different item.
fn shell_parsing_name(path: &Path) -> Option<Vec<u16>> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return None;
    }; // End of let-else prefix.
    let mut units: Vec<u16> = ordinary_prefix(prefix.kind())?;
    let Some(Component::RootDir) = components.next() else {
        return None;
    }; // End of let-else root.
    let mut has_names = false;

    for component in components {
        let Component::Normal(name) = component else {
            return None;
        }; // End of let-else name.
        let is_ambiguous = !is_ordinary_name(name);

        if is_ambiguous {
            return None;
        } // End of if is_ambiguous.

        units.push(BACKSLASH);
        units.extend(name.encode_wide());
        has_names = true;
    } // End of for component.

    let is_root_only = !has_names;

    if is_root_only {
        units.push(BACKSLASH);
    } // End of if is_root_only.

    units.push(0);
    Some(units)
} // End of fn shell_parsing_name.

/// The ordinary prefix units (`D:` or `\\host\share`) of a drive or UNC prefix.
fn ordinary_prefix(kind: Prefix<'_>) -> Option<Vec<u16>> {
    match kind {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(vec![u16::from(letter), COLON]),
        Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => {
            let is_ipc_share =
                share.eq_ignore_ascii_case("pipe") || share.eq_ignore_ascii_case("mailslot");
            let is_safe = is_ordinary_name(host) && is_ordinary_name(share) && !is_ipc_share;

            is_safe.then(|| {
                let mut units: Vec<u16> = vec![BACKSLASH, BACKSLASH];

                units.extend(host.encode_wide());
                units.push(BACKSLASH);
                units.extend(share.encode_wide());
                units
            })
        }
        Prefix::Verbatim(_) | Prefix::DeviceNS(_) => None,
    } // End of match kind.
} // End of fn ordinary_prefix.

/// True when `name` means the same item in ordinary path parsing: not empty, no trailing dot
/// or space, no control or reserved character, not a device name.
fn is_ordinary_name(name: &OsStr) -> bool {
    let units: Vec<u16> = name.encode_wide().collect();
    let has_bad_end = matches!(units.last(), None | Some(0x2E | 0x20));
    let has_bad_unit = units
        .iter()
        .any(|unit| *unit < 0x20 || FORBIDDEN_UNITS.contains(unit));

    !has_bad_end && !has_bad_unit && !is_device_name(name)
} // End of fn is_ordinary_name.

/// True when `name` (before its first dot, trailing spaces ignored) is a reserved device.
fn is_device_name(name: &OsStr) -> bool {
    let text = name.to_string_lossy();
    let stem: &str = text.split('.').next().unwrap_or_default().trim_end();
    let is_fixed = DEVICE_NAMES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device));
    let is_numbered = NUMBERED_DEVICES
        .iter()
        .any(|device| is_numbered_device(stem, device));

    is_fixed || is_numbered
} // End of fn is_device_name.

/// True when `stem` is `device` followed by one digit 1-9 or a superscript 1-3.
fn is_numbered_device(stem: &str, device: &str) -> bool {
    let Some(head) = stem.get(..device.len()) else {
        return false;
    }; // End of let-else head.
    let tail: &str = stem.get(device.len()..).unwrap_or_default();
    let is_digit = matches!(tail, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9");
    let is_superscript = matches!(tail, "\u{b9}" | "\u{b2}" | "\u{b3}");

    head.eq_ignore_ascii_case(device) && (is_digit || is_superscript)
} // End of fn is_numbered_device.

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::UI::Shell::COPYENGINE_E_RECYCLE_SIZE_TOO_BIG;

    fn parsed(text: &str) -> Option<String> {
        shell_parsing_name(Path::new(text)).map(|units| {
            let end = units.len().saturating_sub(1);

            OsString::from_wide(&units[..end])
                .to_string_lossy()
                .into_owned()
        })
    } // End of fn parsed.

    #[test]
    fn recycle_parsing_name_drops_the_verbatim_prefix() {
        assert_eq!(parsed(r"\\?\D:\a\b.txt").as_deref(), Some(r"D:\a\b.txt"));
        assert_eq!(parsed(r"D:\a").as_deref(), Some(r"D:\a"));
        assert_eq!(
            parsed(r"\\?\UNC\host\share\x").as_deref(),
            Some(r"\\host\share\x")
        );
    } // End of fn recycle_parsing_name_drops_the_verbatim_prefix.

    #[test]
    fn recycle_parsing_name_refuses_ambiguous_names() {
        assert_eq!(parsed(r"\\?\D:\trailing."), None);
        assert_eq!(parsed(r"\\?\D:\space "), None);
        assert_eq!(parsed(r"\\?\D:\con.txt"), None);
        assert_eq!(parsed(r"\\?\D:\LPT1"), None);
        assert_eq!(parsed(r"\\?\D:\a:stream"), None);
        assert_eq!(parsed(r"\\.\pipe\x"), None);
        assert_eq!(parsed("relative"), None);
        assert_eq!(parsed(r"\\host\pipe\x"), None);
    } // End of fn recycle_parsing_name_refuses_ambiguous_names.

    #[test]
    fn recycle_without_a_bin_maps_to_unsupported() {
        let path = Path::new(r"D:\a.txt");

        for hresult in [
            COPYENGINE_E_RECYCLE_BIN_NOT_FOUND,
            COPYENGINE_E_RECYCLE_FORCE_NUKE,
        ] {
            let error = windows::core::Error::from_hresult(hresult);
            let mapped: OsError = recycle_error(path, &error);

            assert_eq!(mapped.kind(), OsErrorKind::Unsupported);
            assert_eq!(mapped.code(), Some(hresult.0));
        } // End of for hresult.
    } // End of fn recycle_without_a_bin_maps_to_unsupported.

    #[test]
    fn recycle_other_failures_are_not_reported_as_no_bin() {
        let path = Path::new(r"D:\a.txt");
        let denied = windows::core::Error::from_hresult(HRESULT(0x8007_0005_u32 as i32));
        let too_big = windows::core::Error::from_hresult(COPYENGINE_E_RECYCLE_SIZE_TOO_BIG);

        assert_eq!(
            recycle_error(path, &denied).kind(),
            OsErrorKind::AccessDenied
        );
        assert_ne!(
            recycle_error(path, &too_big).kind(),
            OsErrorKind::Unsupported
        );
    } // End of fn recycle_other_failures_are_not_reported_as_no_bin.

    #[test]
    fn recycle_refuses_an_ambiguous_name_as_invalid_data() {
        let refused = WindowsRecycleBin::new().recycle(Path::new(r"\\?\D:\trailing."));

        assert_eq!(refused.unwrap_err().kind(), OsErrorKind::InvalidData);
    } // End of fn recycle_refuses_an_ambiguous_name_as_invalid_data.

    #[test]
    fn recycle_parsing_name_keeps_drive_roots() {
        assert_eq!(parsed(r"\\?\D:\").as_deref(), Some(r"D:\"));
    } // End of fn recycle_parsing_name_keeps_drive_roots.

    /// Opt-in VM test for the claim that `IFileOperation::DeleteItem` deletes permanently
    /// where it cannot recycle: needs `CANDOR_VM_TESTS=1` and `CANDOR_VM_SHARE_DIR`, a
    /// writable folder on a network share (`\\host\share\dir`). It writes one file there,
    /// deletes it with `DeleteItem` and `FOF_ALLOWUNDO` (recycle when possible), and checks it
    /// is gone: a share has no Recycle Bin, so gone means deleted permanently. Test code only:
    /// production code never calls `DeleteItem`.
    #[test]
    #[ignore = "opt-in VM test: CANDOR_VM_TESTS=1 and CANDOR_VM_SHARE_DIR"]
    fn recycle_delete_item_deletes_share_files_permanently_vm() {
        use windows::Win32::System::Com::{CLSCTX_ALL, CoCreateInstance};
        use windows::Win32::UI::Shell::{
            FILEOPERATION_FLAGS, FOF_ALLOWUNDO, FOF_NO_UI, FileOperation, IFileOperation,
        };

        let is_enabled = std::env::var_os("CANDOR_VM_TESTS").is_some_and(|value| value == "1");
        let Some(share_dir) = std::env::var_os("CANDOR_VM_SHARE_DIR") else {
            eprintln!("skipped: CANDOR_VM_SHARE_DIR is not set");
            return;
        };

        if !is_enabled {
            eprintln!("skipped: CANDOR_VM_TESTS is not 1");
            return;
        }

        let file = Path::new(&share_dir).join("candor-delete-item-probe.txt");
        std::fs::write(&file, b"probe").unwrap();
        let name = shell_parsing_name(&file).unwrap();
        let apartment = ComApartment::enter().unwrap();
        // SAFETY: COM is initialized on this thread by `apartment`; static CLSID.
        let operation: IFileOperation =
            unsafe { CoCreateInstance(&FileOperation, None, CLSCTX_ALL) }.unwrap();
        let flags = FILEOPERATION_FLAGS(FOF_NO_UI.0 | FOF_ALLOWUNDO.0);
        // SAFETY: `operation` is a live COM object of this apartment.
        unsafe { operation.SetOperationFlags(flags) }.unwrap();
        // SAFETY: `name` is NUL-terminated and outlives the call.
        let item: IShellItem =
            unsafe { SHCreateItemFromParsingName(PCWSTR(name.as_ptr()), None) }.unwrap();
        // SAFETY: `operation` and `item` are live COM objects of this apartment.
        unsafe { operation.DeleteItem(&item, None) }.unwrap();
        // SAFETY: `operation` is a live COM object with one queued deletion.
        unsafe { operation.PerformOperations() }.unwrap();
        drop(item);
        drop(operation);
        drop(apartment);

        assert!(!file.exists(), "DeleteItem left the share file in place");
        println!("MEASURE DeleteItem on a share removed the file with FOF_ALLOWUNDO set");
    } // End of fn recycle_delete_item_deletes_share_files_permanently_vm.

    #[test]
    fn recycle_parsing_name_keeps_ordinary_names_like_devices() {
        assert_eq!(
            parsed(r"D:\console.txt").as_deref(),
            Some(r"D:\console.txt")
        );
        assert_eq!(parsed(r"D:\COM10").as_deref(), Some(r"D:\COM10"));
    } // End of fn recycle_parsing_name_keeps_ordinary_names_like_devices.
} // End of mod tests.
