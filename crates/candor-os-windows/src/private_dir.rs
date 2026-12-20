//! The quarantine store's private folder, created so that another local user cannot redirect
//! or own any part of its path.
//!
//! - Every missing folder of the path is created with `CreateDirectoryW` and the protected
//!   private DACL (current user and SYSTEM, full control); none inherits its parent's security.
//! - Every folder below the volume root, existing or just created, is opened as itself
//!   (`FILE_FLAG_OPEN_REPARSE_POINT`) and refused when it is a reparse point (a planted
//!   junction or symlink), not a folder, or owned by anyone but the current user, SYSTEM or
//!   Administrators. A volume without security (FAT, exFAT) has no owner to check.
//! - The last folder gets the private DACL and `FILE_ATTRIBUTE_HIDDEN` through that same
//!   handle, and its final path (`GetFinalPathNameByHandleW`) must equal the requested path
//!   (ignoring case), so a folder swapped for a junction after its check is refused too. A
//!   path written with 8.3 short names or through a `subst` drive is refused for the same
//!   reason.

use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use candor_os::{FileAttributes, OsError, OsErrorKind, OsOperation};
use windows::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ACCESS_RIGHTS, FILE_BASIC_INFO, FILE_READ_ATTRIBUTES,
    FILE_WRITE_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};
use windows::core::PCWSTR;

use crate::error::{from_win32, from_windows, win32_from_hresult};
use crate::file_ops::set_attributes_by_handle;
use crate::handle::OwnedHandle;
use crate::identity::final_path_of;
use crate::security::{
    ParsedDescriptor, SecurityTarget, apply_dacl, current_user_sid, owner_sid_of, private_dacl_sddl,
};
use crate::walker::{METADATA_FLAGS, open_handle, path_target, query_info};
use crate::wide::to_verbatim_wide;

/// Every error here belongs to the folder creation.
const OPERATION: OsOperation = OsOperation::CreateDirectory;

/// The well-known SID of the local SYSTEM account.
const SYSTEM_SID: &str = "S-1-5-18";

/// The well-known SID of the local Administrators group.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// What an existing parent folder is opened with: its attributes and its owner.
const PARENT_ACCESS: FILE_ACCESS_RIGHTS =
    FILE_ACCESS_RIGHTS(READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0);

/// What the store folder itself is opened with: also its DACL and its hidden attribute.
const STORE_ACCESS: FILE_ACCESS_RIGHTS = FILE_ACCESS_RIGHTS(
    READ_CONTROL.0 | WRITE_DAC.0 | FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0,
);

/// The private descriptor and the owners a folder of the path may have.
struct PrivatePolicy {
    /// The protected private DACL, parsed once.
    descriptor: ParsedDescriptor,
    /// The current user's SID string.
    user_sid: String,
} // End of struct PrivatePolicy.

impl PrivatePolicy {
    /// Reads the current user's SID and builds the private descriptor.
    fn current(path: &Path) -> Result<Self, OsError> {
        let to_error =
            |error: windows::core::Error| from_windows(OPERATION, path_target(path), &error);
        let sddl: String = private_dacl_sddl().map_err(to_error)?;
        let descriptor = ParsedDescriptor::parse(&sddl).map_err(to_error)?;
        let user_sid: String = current_user_sid().map_err(to_error)?;

        Ok(Self {
            descriptor,
            user_sid,
        })
    } // End of fn current.

    /// True when `sid` may own a folder of the store path.
    fn trusts(&self, sid: &str) -> bool {
        sid == self.user_sid || sid == SYSTEM_SID || sid == ADMINISTRATORS_SID
    } // End of fn trusts.
} // End of impl PrivatePolicy.

/// Creates the hidden private folder `path` with its missing parents, refusing any part of the
/// path that another user could redirect or owns.
///
/// # Errors
///
/// [`OsError`] with operation `CreateDirectory`: `InvalidData` for a relative path, one with
/// `..` segments or a volume root, `ReparseNotFollowed` for a reparse point on the path or a
/// final path that differs, `AccessDenied` for a folder of another owner, and the OS error of
/// a failed open, create or write.
pub(crate) fn create_private_dir(path: &Path) -> Result<(), OsError> {
    let parents: Vec<&Path> = parents_below_root(path)?;
    let policy = PrivatePolicy::current(path)?;

    for parent in parents {
        let handle: OwnedHandle = open_or_create(parent, &policy, PARENT_ACCESS)?;

        check_trusted_folder(&handle, parent, &policy)?;
    } // End of for parent.

    let handle: OwnedHandle = open_or_create(path, &policy, STORE_ACCESS)?;

    check_trusted_folder(&handle, path, &policy)?;
    secure_store_folder(&handle, path, &policy)
} // End of fn create_private_dir.

/// The folders between the volume root and `path` (both excluded), outermost first.
fn parents_below_root(path: &Path) -> Result<Vec<&Path>, OsError> {
    let is_plain_absolute = path.is_absolute() && has_only_names(path);
    let has_name = path.file_name().is_some();
    let is_refused = !(is_plain_absolute && has_name);

    if is_refused {
        return Err(OsError::new(
            OPERATION,
            path_target(path),
            OsErrorKind::InvalidData,
        ));
    } // End of if is_refused.

    let mut parents: Vec<&Path> = path
        .ancestors()
        .skip(1)
        .filter(|ancestor| ancestor.file_name().is_some())
        .collect();

    parents.reverse();
    Ok(parents)
} // End of fn parents_below_root.

/// True when no component is `..` (interior `.` segments are dropped by `Path` itself).
fn has_only_names(path: &Path) -> bool {
    path.components().all(|component| {
        matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::Normal(_)
        )
    })
} // End of fn has_only_names.

/// Opens `folder` as itself with `access`, creating it privately first when it is missing.
fn open_or_create(
    folder: &Path,
    policy: &PrivatePolicy,
    access: FILE_ACCESS_RIGHTS,
) -> Result<OwnedHandle, OsError> {
    match open_folder(folder, access) {
        Err(error) if error.kind() == OsErrorKind::NotFound => {
            create_new(folder, policy)?;
            open_folder(folder, access)
        }
        other => other,
    } // End of match open_folder.
} // End of fn open_or_create.

/// Opens `folder` itself (never a link's target) with `access`.
fn open_folder(folder: &Path, access: FILE_ACCESS_RIGHTS) -> Result<OwnedHandle, OsError> {
    open_handle(folder, access, METADATA_FLAGS)
        .map_err(|error| from_windows(OPERATION, path_target(folder), &error))
} // End of fn open_folder.

/// Creates `folder` with the private descriptor; a folder that appeared meanwhile is left for
/// the caller's check.
fn create_new(folder: &Path, policy: &PrivatePolicy) -> Result<(), OsError> {
    match create_with_descriptor(folder, &policy.descriptor) {
        Ok(()) => Ok(()),
        Err(error) if is_already_existing(&error) => Ok(()),
        Err(error) => Err(from_windows(OPERATION, path_target(folder), &error)),
    } // End of match create_with_descriptor.
} // End of fn create_new.

/// One `CreateDirectoryW` with the descriptor of `parsed`.
fn create_with_descriptor(path: &Path, parsed: &ParsedDescriptor) -> windows::core::Result<()> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: parsed.descriptor_pointer(),
        bInheritHandle: false.into(),
    };

    // SAFETY: `wide` is NUL-terminated; `attributes` and the descriptor it points to (owned
    // by `parsed`) outlive the call.
    unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&raw const attributes)) }
} // End of fn create_with_descriptor.

/// True when a create failed because the name exists.
fn is_already_existing(error: &windows::core::Error) -> bool {
    win32_from_hresult(error.code().0) == Some(ERROR_ALREADY_EXISTS.0)
} // End of fn is_already_existing.

/// Refuses a folder handle that is a reparse point, a file, or owned by an untrusted SID.
fn check_trusted_folder(
    handle: &OwnedHandle,
    folder: &Path,
    policy: &PrivatePolicy,
) -> Result<(), OsError> {
    let to_error =
        |error: windows::core::Error| from_windows(OPERATION, path_target(folder), &error);
    let info: FILE_BASIC_INFO = query_info(handle).map_err(to_error)?;
    let attributes = FileAttributes(info.FileAttributes);
    let is_reparse = attributes.is_reparse_point();
    let is_not_directory = !attributes.is_directory();

    if is_reparse {
        return Err(OsError::new(
            OPERATION,
            path_target(folder),
            OsErrorKind::ReparseNotFollowed,
        ));
    } // End of if is_reparse.

    if is_not_directory {
        return Err(from_win32(
            OPERATION,
            path_target(folder),
            ERROR_ALREADY_EXISTS.0,
        ));
    } // End of if is_not_directory.

    let owner: Option<String> = owner_sid_of(handle).map_err(to_error)?;
    let is_foreign = owner.is_some_and(|sid| !policy.trusts(&sid));

    if is_foreign {
        return Err(OsError::new(
            OPERATION,
            path_target(folder),
            OsErrorKind::AccessDenied,
        ));
    } // End of if is_foreign.

    Ok(())
} // End of fn check_trusted_folder.

/// Writes the private DACL and the hidden attribute through `handle`, after checking that the
/// handle's final path is still `path`.
fn secure_store_folder(
    handle: &OwnedHandle,
    path: &Path,
    policy: &PrivatePolicy,
) -> Result<(), OsError> {
    let to_error = |error: windows::core::Error| from_windows(OPERATION, path_target(path), &error);
    let final_path: PathBuf = final_path_of(handle, path, OPERATION)?;
    let is_redirected = !is_same_path(&final_path, path);

    if is_redirected {
        return Err(OsError::new(
            OPERATION,
            path_target(path),
            OsErrorKind::ReparseNotFollowed,
        ));
    } // End of if is_redirected.

    apply_dacl(SecurityTarget::Handle(handle), &policy.descriptor).map_err(to_error)?;
    hide(handle).map_err(to_error)
} // End of fn secure_store_folder.

/// True when `final_path` names `requested` (both in `\\?\` form, case ignored the way the OS
/// compares names).
fn is_same_path(final_path: &Path, requested: &Path) -> bool {
    let actual: Vec<u16> = final_path.as_os_str().encode_wide().collect();
    let mut expected: Vec<u16> = to_verbatim_wide(requested);

    expected.pop();
    // SAFETY: both slices are live locals for the whole call; their lengths are below the
    // longest Windows path, so they fit the API's `i32` counts.
    let compared = unsafe { CompareStringOrdinal(&actual, &expected, true) };

    compared == CSTR_EQUAL
} // End of fn is_same_path.

/// Adds `FILE_ATTRIBUTE_HIDDEN` to the folder behind `handle`.
fn hide(handle: &OwnedHandle) -> windows::core::Result<()> {
    let info: FILE_BASIC_INFO = query_info(handle)?;
    let hidden = FileAttributes(info.FileAttributes | FileAttributes::HIDDEN);

    set_attributes_by_handle(handle, hidden)
} // End of fn hide.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_dir_parents_exclude_the_root_and_the_folder_itself() {
        let path = Path::new(r"D:\a\b\c");
        let parents: Vec<&Path> = parents_below_root(path).unwrap();

        assert_eq!(parents, vec![Path::new(r"D:\a"), Path::new(r"D:\a\b")]);
    } // End of fn private_dir_parents_exclude_the_root_and_the_folder_itself.

    #[test]
    fn private_dir_refuses_relative_root_and_parent_paths() {
        for text in [r"a\b", r"D:\a\..\b", r"D:\"] {
            let refused = parents_below_root(Path::new(text)).unwrap_err();

            assert_eq!(refused.kind(), OsErrorKind::InvalidData, "{text}");
        } // End of for text.
    } // End of fn private_dir_refuses_relative_root_and_parent_paths.

    #[test]
    fn private_dir_trusts_only_the_user_system_and_administrators() {
        let policy = PrivatePolicy {
            descriptor: ParsedDescriptor::parse("D:P(A;OICI;FA;;;SY)").unwrap(),
            user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
        };

        assert!(policy.trusts("S-1-5-21-1-2-3-1001"));
        assert!(policy.trusts(SYSTEM_SID));
        assert!(policy.trusts(ADMINISTRATORS_SID));
        assert!(!policy.trusts("S-1-5-21-1-2-3-1002"));
        assert!(!policy.trusts("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
    } // End of fn private_dir_trusts_only_the_user_system_and_administrators.

    #[test]
    fn private_dir_same_path_ignores_case_but_not_other_names() {
        let requested = Path::new(r"D:\Store\Session");

        assert!(is_same_path(Path::new(r"\\?\d:\store\SESSION"), requested));
        assert!(!is_same_path(
            Path::new(r"\\?\D:\Elsewhere\Session"),
            requested
        ));
    } // End of fn private_dir_same_path_ignores_case_but_not_other_names.
} // End of mod tests.
