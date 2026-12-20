//! A destination folder held open by handle, and new files created relative to that handle
//! (part H.2.2, the elevated copy-out).
//!
//! An elevated process that writes a file by path can be redirected: a parent folder swapped
//! for a junction between the check and the create sends the write somewhere else with admin
//! rights. So the folder is opened once with `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS |
//! FILE_FLAG_OPEN_REPARSE_POINT)` and no delete sharing (it cannot be renamed or removed while
//! held); a folder that is itself a reparse point is refused, and the folder's final path
//! (`GetFinalPathNameByHandleW`) must equal the requested one, which rules out a junction or
//! link in any component. The caller checks that final path, then the new file is created with
//! `NtCreateFile(RootDirectory = folder handle, FILE_CREATE, FILE_OPEN_REPARSE_POINT)`: it lands
//! in the folder that was checked, whatever the path names afterwards. A partial file is
//! deleted through its own handle (`FileDispositionInfo`), never by path.

use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};

use candor_os::{FileAttributes, OsError, OsErrorKind, OsOperation, OsTarget};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile,
};
use windows::Win32::Foundation::{GENERIC_WRITE, HANDLE, OBJ_CASE_INSENSITIVE, UNICODE_STRING};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_SHARE_MODE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FileDispositionInfo, OPEN_EXISTING, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::core::{PCWSTR, PWSTR};

use crate::error::from_windows;
use crate::handle::OwnedHandle;
use crate::identity::final_path_of;
use crate::walker::query_info;
use crate::wide::to_verbatim_wide;

/// The access the folder handle is opened with: list, add a file, traverse.
const FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY.0 | FILE_ADD_FILE.0 | FILE_TRAVERSE.0;

/// The access a new file is created with: write its data, delete it through its handle.
const NEW_FILE_ACCESS: u32 = GENERIC_WRITE.0 | DELETE.0 | SYNCHRONIZE.0;

/// The longest file name `UNICODE_STRING` can hold, in UTF-16 units.
const MAX_NAME_UNITS: usize = 32_767;

/// A folder held open by handle, with its verified final path.
#[derive(Debug)]
pub struct HeldFolder {
    /// The folder handle (no delete sharing: it cannot be renamed or removed while held).
    handle: OwnedHandle,
    /// The folder's final path (`\\?\` form), equal to the requested path.
    final_path: PathBuf,
    /// The operation errors are reported under.
    operation: OsOperation,
} // End of struct HeldFolder.

impl HeldFolder {
    /// Opens `folder` and confirms it is a real folder reached without any reparse point.
    ///
    /// # Errors
    ///
    /// [`OsError`] with `operation`: the open error; `ReparseNotFollowed` when the folder is a
    /// reparse point, is not a folder or its final path differs from `folder` (a junction or
    /// link in some component).
    pub fn open(folder: &Path, operation: OsOperation) -> Result<Self, OsError> {
        let handle: OwnedHandle = open_folder(folder, operation)?;

        check_plain_folder(&handle, folder, operation)?;

        let final_path: PathBuf = final_path_of(&handle, folder, operation)?;
        let is_same_path = is_same_folder(&final_path, folder);

        if !is_same_path {
            return Err(OsError::new(
                operation,
                OsTarget::Path(folder.to_path_buf()),
                OsErrorKind::ReparseNotFollowed,
            ));
        } // End of if not is_same_path.

        Ok(Self {
            handle,
            final_path,
            operation,
        })
    } // End of fn open.

    /// The folder's final path, as resolved by its handle.
    #[must_use]
    pub fn final_path(&self) -> &Path {
        &self.final_path
    } // End of fn final_path.

    /// Creates the new file `name` inside the held folder; never replaces an existing file
    /// and never follows a reparse point.
    ///
    /// # Errors
    ///
    /// [`OsError`]: `InvalidData` for a name that is empty, `.`, `..` or holds a separator,
    /// `:` or NUL; the create error (an existing name included).
    pub fn create_new_file(&self, name: &OsStr) -> Result<NewFile, OsError> {
        let target_path: PathBuf = self.final_path.join(name);
        let mut units: Vec<u16> = name.encode_wide().collect();
        let is_valid = is_plain_name(&units);

        if !is_valid {
            return Err(OsError::new(
                self.operation,
                OsTarget::Path(target_path),
                OsErrorKind::InvalidData,
            ));
        } // End of if not is_valid.

        let raw: HANDLE = create_relative(&self.handle, &mut units)
            .map_err(|error| from_windows(self.operation, OsTarget::Path(target_path), &error))?;
        // SAFETY: `raw` was just returned by a successful NtCreateFile; nothing else owns it.
        let file: File = unsafe { file_from_raw(raw) };

        Ok(NewFile { file })
    } // End of fn create_new_file.
} // End of impl HeldFolder.

/// A file this process just created, open for writing and deletable through its handle.
#[derive(Debug)]
pub struct NewFile {
    /// The open file.
    file: File,
} // End of struct NewFile.

impl NewFile {
    /// The open file, for writing.
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    } // End of fn file_mut.

    /// Keeps the file and closes it.
    pub fn keep(self) {
        drop(self.file);
    } // End of fn keep.

    /// Deletes the file through its own handle (`FileDispositionInfo`), then closes it: the
    /// path is never resolved again.
    ///
    /// # Errors
    ///
    /// The `windows` error of `SetFileInformationByHandle`.
    pub fn discard(self) -> windows::core::Result<()> {
        let info = FILE_DISPOSITION_INFO {
            DeleteFile: true.into(),
        };
        let size: u32 = u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(u32::MAX);
        let raw: RawHandle = self.file.as_raw_handle();

        // SAFETY: the file handle is open with DELETE access; `info` is a valid
        // FILE_DISPOSITION_INFO of `size` bytes that outlives the call.
        unsafe {
            SetFileInformationByHandle(
                HANDLE(raw),
                FileDispositionInfo,
                (&raw const info).cast(),
                size,
            )
        }
    } // End of fn discard.
} // End of impl NewFile.

/// Opens the folder without following a reparse point and without delete sharing.
fn open_folder(folder: &Path, operation: OsOperation) -> Result<OwnedHandle, OsError> {
    let wide: Vec<u16> = to_verbatim_wide(folder);
    let share: FILE_SHARE_MODE = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call; no security
    // attributes or template handle are passed; OPEN_EXISTING never creates anything.
    let opened = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FOLDER_ACCESS,
            share,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }
    .map_err(|error| from_windows(operation, OsTarget::Path(folder.to_path_buf()), &error))?;

    // SAFETY: `opened` was just returned by CreateFileW and nothing else holds or closes it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(opened) };

    owned.ok_or_else(|| {
        OsError::new(
            operation,
            OsTarget::Path(folder.to_path_buf()),
            OsErrorKind::NotFound,
        )
    })
} // End of fn open_folder.

/// Refuses a handle that is a reparse point or not a folder.
fn check_plain_folder(
    handle: &OwnedHandle,
    folder: &Path,
    operation: OsOperation,
) -> Result<(), OsError> {
    let info: FILE_ATTRIBUTE_TAG_INFO = query_info(handle)
        .map_err(|error| from_windows(operation, OsTarget::Path(folder.to_path_buf()), &error))?;
    let is_reparse = info.FileAttributes & FileAttributes::REPARSE_POINT != 0;
    let is_folder = info.FileAttributes & FileAttributes::DIRECTORY != 0;

    if is_reparse || !is_folder {
        Err(OsError::new(
            operation,
            OsTarget::Path(folder.to_path_buf()),
            OsErrorKind::ReparseNotFollowed,
        ))
    } else {
        Ok(())
    } // End of if is_reparse or not is_folder.
} // End of fn check_plain_folder.

/// True when the final path and the requested folder name the same path (`\\?\` form, ASCII
/// case and trailing separators ignored). Any other difference, an 8.3 name included, counts
/// as a different folder: the copy is refused rather than guessed.
#[must_use]
pub fn is_same_folder(final_path: &Path, requested: &Path) -> bool {
    let final_units: Vec<u16> = to_verbatim_wide(final_path);
    let requested_units: Vec<u16> = to_verbatim_wide(requested);
    let final_trimmed: &[u16] = trim_path_end(&final_units);
    let requested_trimmed: &[u16] = trim_path_end(&requested_units);
    let is_same_length = final_trimmed.len() == requested_trimmed.len();

    is_same_length
        && final_trimmed
            .iter()
            .zip(requested_trimmed)
            .all(|(left, right)| ascii_lower(*left) == ascii_lower(*right))
} // End of fn is_same_folder.

/// The units without the terminating NULs and trailing separators.
fn trim_path_end(units: &[u16]) -> &[u16] {
    let end: usize = units
        .iter()
        .rposition(|unit| !is_path_end_unit(*unit))
        .map_or(0, |last| last.saturating_add(1));

    units.get(..end).unwrap_or_default()
} // End of fn trim_path_end.

/// NUL or a path separator.
fn is_path_end_unit(unit: u16) -> bool {
    unit == 0 || unit == u16::from(b'\\') || unit == u16::from(b'/')
} // End of fn is_path_end_unit.

/// The unit with ASCII `A`..=`Z` lowered.
fn ascii_lower(unit: u16) -> u16 {
    let is_upper = (u16::from(b'A')..=u16::from(b'Z')).contains(&unit);

    if is_upper { unit + 32 } else { unit }
} // End of fn ascii_lower.

/// True for a single file name: not empty, `.` or `..`, and no separator, `:` or NUL.
#[must_use]
pub fn is_plain_name(units: &[u16]) -> bool {
    let dot: u16 = u16::from(b'.');
    let is_empty = units.is_empty();
    let is_dot_name = units == [dot] || units == [dot, dot];
    let has_forbidden = units.iter().any(|unit| is_forbidden_name_unit(*unit));
    let is_too_long = units.len() > MAX_NAME_UNITS;

    !is_empty && !is_dot_name && !has_forbidden && !is_too_long
} // End of fn is_plain_name.

/// A separator, `:` or NUL.
fn is_forbidden_name_unit(unit: u16) -> bool {
    unit == 0 || unit == u16::from(b'\\') || unit == u16::from(b'/') || unit == u16::from(b':')
} // End of fn is_forbidden_name_unit.

/// `NtCreateFile` of `name` relative to `folder`: a new file only, never a reparse point.
fn create_relative(folder: &OwnedHandle, name: &mut [u16]) -> windows::core::Result<HANDLE> {
    let byte_length: u16 = u16::try_from(name.len().saturating_mul(2))
        .map_err(|_| windows::core::Error::from(windows::Win32::Foundation::E_INVALIDARG))?;
    let object_name = UNICODE_STRING {
        Length: byte_length,
        MaximumLength: byte_length,
        Buffer: PWSTR(name.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: folder.raw(),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let options = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;
    let mut created = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();

    // SAFETY: every pointer refers to a local that outlives the call: `attributes` points at
    // `object_name`, whose buffer is `name` (`byte_length` bytes, no NUL needed); the root is
    // an open folder handle; FILE_CREATE fails on an existing name; no EA buffer is passed.
    let status = unsafe {
        NtCreateFile(
            &raw mut created,
            FILE_ACCESS_RIGHTS(NEW_FILE_ACCESS),
            &raw const attributes,
            &raw mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_MODE(0),
            FILE_CREATE,
            options,
            None,
            0,
        )
    };

    status.ok()?;
    Ok(created)
} // End of fn create_relative.

/// Wraps a raw handle in a [`File`] that closes it on drop.
///
/// # Safety
///
/// `raw` must be an open file handle this process owns and that nothing else closes or uses
/// after the returned value drops.
unsafe fn file_from_raw(raw: HANDLE) -> File {
    // SAFETY: the caller guarantees an owned, open file handle.
    unsafe { File::from_raw_handle(raw.0) }
} // End of fn file_from_raw.

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sandbox(name: &str) -> Option<candor_testkit::Sandbox> {
        match candor_testkit::Sandbox::new(name) {
            Ok(created) => Some(created),
            Err(candor_testkit::SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                None
            }
            Err(other) => panic!("sandbox: {other}"),
        }
    }

    #[test]
    fn plain_names_are_accepted_and_paths_refused() {
        for good in ["a.txt", "report (1).bin", "x"] {
            let units: Vec<u16> = good.encode_utf16().collect();
            assert!(is_plain_name(&units), "{good}");
        }
        for bad in ["", ".", "..", r"a\b", "a/b", "a:b", "C:", "a\0b"] {
            let units: Vec<u16> = bad.encode_utf16().collect();
            assert!(!is_plain_name(&units), "{bad}");
        }
    }

    #[test]
    fn same_folder_ignores_ascii_case_and_trailing_separators() {
        assert!(is_same_folder(
            Path::new(r"\\?\D:\Out\Sub"),
            Path::new(r"d:\out\sub\")
        ));
        assert!(is_same_folder(Path::new(r"\\?\D:\"), Path::new(r"D:\")));
        assert!(!is_same_folder(
            Path::new(r"\\?\C:\Windows\System32"),
            Path::new(r"D:\out\link")
        ));
        assert!(!is_same_folder(
            Path::new(r"\\?\D:\out\sub2"),
            Path::new(r"D:\out\sub")
        ));
    }

    #[test]
    fn a_held_folder_creates_a_new_file_inside_it() {
        let Some(sandbox) = sandbox("held-folder-create") else {
            return;
        };
        let folder = HeldFolder::open(sandbox.path(), OsOperation::CopyFromShadowCopy).unwrap();
        let mut created = folder.create_new_file(OsStr::new("new.bin")).unwrap();

        created.file_mut().write_all(b"abc").unwrap();
        created.keep();

        assert_eq!(
            std::fs::read(sandbox.path().join("new.bin")).unwrap(),
            b"abc"
        );
    }

    #[test]
    fn an_existing_name_is_never_replaced() {
        let Some(sandbox) = sandbox("held-folder-exists") else {
            return;
        };
        std::fs::write(sandbox.path().join("taken.bin"), b"keep me").unwrap();
        let folder = HeldFolder::open(sandbox.path(), OsOperation::CopyFromShadowCopy).unwrap();

        assert!(folder.create_new_file(OsStr::new("taken.bin")).is_err());
        assert_eq!(
            std::fs::read(sandbox.path().join("taken.bin")).unwrap(),
            b"keep me"
        );
    }

    #[test]
    fn a_discarded_file_is_deleted_through_its_handle() {
        let Some(sandbox) = sandbox("held-folder-discard") else {
            return;
        };
        let folder = HeldFolder::open(sandbox.path(), OsOperation::CopyFromShadowCopy).unwrap();
        let mut created = folder.create_new_file(OsStr::new("partial.bin")).unwrap();

        created.file_mut().write_all(b"half").unwrap();
        created.discard().unwrap();

        assert!(!sandbox.path().join("partial.bin").exists());
    }

    #[test]
    fn a_junction_folder_is_refused() {
        let Some(sandbox) = sandbox("held-folder-junction") else {
            return;
        };
        let target = sandbox.path().join("real");
        let link = sandbox.path().join("link");

        std::fs::create_dir(&target).unwrap();
        candor_testkit::windows_fixtures::create_junction(&sandbox, &link, &target).unwrap();

        let error = HeldFolder::open(&link, OsOperation::CopyFromShadowCopy).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::ReparseNotFollowed);
    }

    #[test]
    fn a_junction_in_a_parent_component_is_refused() {
        let Some(sandbox) = sandbox("held-folder-junction-parent") else {
            return;
        };
        let target = sandbox.path().join("real");
        let link = sandbox.path().join("link");

        std::fs::create_dir_all(target.join("inner")).unwrap();
        candor_testkit::windows_fixtures::create_junction(&sandbox, &link, &target).unwrap();

        let error =
            HeldFolder::open(&link.join("inner"), OsOperation::CopyFromShadowCopy).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::ReparseNotFollowed);
        assert!(!target.join("inner").join("x.bin").exists());
    }
} // End of mod tests.
