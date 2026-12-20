//! `WindowsKnownFolders`: known folders through `SHGetKnownFolderPath` and environment
//! variables, both read-only.
//!
//! The shell's out-string is freed with `CoTaskMemFree` inside `CoTaskString`; paths stay in
//! UTF-16 (`OsString`) end to end. `%TEMP%` has no known-folder id, so it is read through
//! `GetTempPath2W` (`std::env::temp_dir`). Environment variables are read with
//! `GetEnvironmentVariableW` (`std::env::var_os`), losslessly.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use candor_os::{KnownFolder, KnownFolders, OsError, OsErrorKind, OsOperation, OsTarget};
use windows::Win32::UI::Shell::{
    FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_ProgramData,
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_RoamingAppData,
    FOLDERID_UserProfiles, FOLDERID_UserProgramFiles, FOLDERID_Windows, KF_FLAG_DEFAULT,
    SHGetKnownFolderPath,
};
use windows::core::GUID;

use crate::com::CoTaskString;
use crate::error::from_windows;

/// Resolves known folders and environment variables for the current user.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsKnownFolders;

impl WindowsKnownFolders {
    /// Creates the resolver.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsKnownFolders.

impl KnownFolders for WindowsKnownFolders {
    fn path(&self, folder: KnownFolder) -> Result<PathBuf, OsError> {
        let target = OsTarget::System;

        match folder_id(folder) {
            FolderSource::Shell(id) => shell_folder_path(&id)
                .map_err(|error| from_windows(OsOperation::ResolveKnownFolder, target, &error)),
            FolderSource::TempDirectory => Ok(std::env::temp_dir()),
            FolderSource::Unknown => Err(OsError::new(
                OsOperation::ResolveKnownFolder,
                target,
                OsErrorKind::Unsupported,
            )),
        } // End of match folder_id.
    } // End of fn path.

    fn env_var(&self, name: &OsStr) -> Option<OsString> {
        std::env::var_os(name)
    } // End of fn env_var.
} // End of impl KnownFolders for WindowsKnownFolders.

/// Where a known folder's path comes from.
enum FolderSource {
    /// A shell known-folder id.
    Shell(GUID),
    /// The user's temporary folder (`GetTempPath2W`).
    TempDirectory,
    /// A folder this build does not know.
    Unknown,
} // End of enum FolderSource.

/// The source of `folder`'s path.
fn folder_id(folder: KnownFolder) -> FolderSource {
    match folder {
        KnownFolder::Profile => FolderSource::Shell(FOLDERID_Profile),
        KnownFolder::LocalAppData => FolderSource::Shell(FOLDERID_LocalAppData),
        KnownFolder::RoamingAppData => FolderSource::Shell(FOLDERID_RoamingAppData),
        KnownFolder::UserPrograms => FolderSource::Shell(FOLDERID_UserProgramFiles),
        KnownFolder::Downloads => FolderSource::Shell(FOLDERID_Downloads),
        KnownFolder::Temp => FolderSource::TempDirectory,
        KnownFolder::Windows => FolderSource::Shell(FOLDERID_Windows),
        KnownFolder::ProgramFiles => FolderSource::Shell(FOLDERID_ProgramFiles),
        KnownFolder::ProgramFilesX86 => FolderSource::Shell(FOLDERID_ProgramFilesX86),
        KnownFolder::ProgramData => FolderSource::Shell(FOLDERID_ProgramData),
        KnownFolder::UserProfiles => FolderSource::Shell(FOLDERID_UserProfiles),
        _ => FolderSource::Unknown,
    } // End of match folder.
} // End of fn folder_id.

/// The path of the shell known folder `id` for the current user.
fn shell_folder_path(id: &GUID) -> windows::core::Result<PathBuf> {
    // SAFETY: `id` points to a GUID that outlives the call; no token means the current user;
    // the returned string is handed to `CoTaskString` right away, which frees it.
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }?;
    // SAFETY: `raw` was just allocated by the shell with `CoTaskMemAlloc` and is owned by
    // nothing else.
    let text: CoTaskString = unsafe { CoTaskString::new(raw) };

    Ok(PathBuf::from(text.to_os_string()))
} // End of fn shell_folder_path.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_folders_resolve_to_absolute_paths() {
        let folders = WindowsKnownFolders::new();

        for folder in [
            KnownFolder::LocalAppData,
            KnownFolder::Windows,
            KnownFolder::UserProfiles,
            KnownFolder::Temp,
        ] {
            let path: PathBuf = folders.path(folder).unwrap();

            assert!(path.is_absolute(), "{folder:?} -> {}", path.display());
        } // End of for folder.
    } // End of fn known_folders_resolve_to_absolute_paths.

    #[test]
    fn known_folders_env_var_reads_set_and_unset_variables() {
        let folders = WindowsKnownFolders::new();
        let missing = OsStr::new("CANDOR_SURELY_UNSET_VARIABLE_7F3A");

        assert!(folders.env_var(OsStr::new("SystemRoot")).is_some());
        assert_eq!(folders.env_var(missing), None);
    } // End of fn known_folders_env_var_reads_set_and_unset_variables.

    #[test]
    fn known_folders_local_app_data_matches_its_variable() {
        let folders = WindowsKnownFolders::new();
        let resolved: PathBuf = folders.path(KnownFolder::LocalAppData).unwrap();
        let variable = folders
            .env_var(OsStr::new("LOCALAPPDATA"))
            .map(PathBuf::from);

        assert_eq!(Some(resolved), variable);
    } // End of fn known_folders_local_app_data_matches_its_variable.
} // End of mod tests.
