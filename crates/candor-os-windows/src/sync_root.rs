//! `WindowsSyncRoots`: the cloud provider syncing a path (spec rule 7), through
//! `CfGetSyncRootInfoByPath` with `CF_SYNC_ROOT_INFO_PROVIDER`.
//!
//! The call reads registration data only and opens no file content, so nothing is downloaded.
//! "Not under a sync root" (`ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT`) is `Ok(None)`, and so is
//! `ERROR_INVALID_FUNCTION`: measured on a local NTFS data volume with no sync root (Phase 2),
//! the call fails that way because the Cloud Files filter is not attached to the volume, and a
//! volume without that filter cannot hold a registered sync root. Answers are
//! cached per folder: a file is looked up through its parent folder, a folder through itself,
//! so one call covers a directory's files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use candor_os::{FileAttributes, OsError, OsOperation, SyncProvider, SyncRootProbe};
use windows::Win32::Foundation::{ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT, ERROR_INVALID_FUNCTION};
use windows::Win32::Storage::CloudFilters::{
    CF_SYNC_ROOT_INFO_PROVIDER, CF_SYNC_ROOT_PROVIDER_INFO, CfGetSyncRootInfoByPath,
};
use windows::core::PCWSTR;

use crate::error::{from_windows, win32_from_hresult};
use crate::free_space::without_verbatim_prefix;
use crate::walker::{attributes_of, path_target};
use crate::wide::{from_wide_nul, to_verbatim_wide};

/// `MAX_PATH`, the longest ordinary path (without its NUL), in UTF-16 units.
const MAX_PATH_UNITS: usize = 260;

/// Folders cached before the cache is cleared (bounds memory on huge plans).
const MAX_CACHED_FOLDERS: usize = 4_096;

/// Finds sync roots, caching the answer per folder.
#[derive(Debug, Default)]
pub struct WindowsSyncRoots {
    /// Folder -> provider (or `None` when not synced).
    cache: Mutex<HashMap<PathBuf, Option<SyncProvider>>>,
} // End of struct WindowsSyncRoots.

impl WindowsSyncRoots {
    /// Creates the probe with an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// The cached answer for `folder`, if any.
    fn cached(&self, folder: &Path) -> Option<Option<SyncProvider>> {
        // A poisoned cache still holds valid answers; the panic that poisoned it was elsewhere.
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);

        cache.get(folder).cloned()
    } // End of fn cached.

    /// Stores the answer for `folder`, clearing the cache first when it is full.
    fn store(&self, folder: PathBuf, answer: Option<SyncProvider>) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let is_full = cache.len() >= MAX_CACHED_FOLDERS;

        if is_full {
            cache.clear();
        } // End of if is_full.

        cache.insert(folder, answer);
    } // End of fn store.
} // End of impl WindowsSyncRoots.

impl SyncRootProbe for WindowsSyncRoots {
    fn sync_provider(&self, path: &Path) -> Result<Option<SyncProvider>, OsError> {
        let folder: PathBuf = lookup_folder(path)?;

        if let Some(answer) = self.cached(&folder) {
            return Ok(answer);
        } // End of if let cached.

        let answer: Option<SyncProvider> = query_provider(&folder)?;

        self.store(folder, answer.clone());
        Ok(answer)
    } // End of fn sync_provider.
} // End of impl SyncRootProbe for WindowsSyncRoots.

/// The folder whose answer covers `path`: itself for a folder, the parent for anything else.
fn lookup_folder(path: &Path) -> Result<PathBuf, OsError> {
    let attributes = FileAttributes(attributes_of(path, OsOperation::QuerySyncRoot)?);
    let is_file = !attributes.is_directory();
    let parent: Option<&Path> = path.parent();

    let folder: &Path = match parent {
        Some(found) if is_file => found,
        _ => path,
    }; // End of match parent.

    Ok(folder.to_path_buf())
} // End of fn lookup_folder.

/// Asks the Cloud Files API which provider syncs `folder`.
fn query_provider(folder: &Path) -> Result<Option<SyncProvider>, OsError> {
    let wide: Vec<u16> = api_path(folder);
    let mut info = CF_SYNC_ROOT_PROVIDER_INFO::default();
    let size: u32 = u32::try_from(size_of::<CF_SYNC_ROOT_PROVIDER_INFO>()).unwrap_or(u32::MAX);
    // SAFETY: `wide` is a NUL-terminated path that outlives the call; `info` is a local
    // CF_SYNC_ROOT_PROVIDER_INFO of `size` bytes, the layout CF_SYNC_ROOT_INFO_PROVIDER fills;
    // the returned-length output is not needed.
    let result = unsafe {
        CfGetSyncRootInfoByPath(
            PCWSTR(wide.as_ptr()),
            CF_SYNC_ROOT_INFO_PROVIDER,
            (&raw mut info).cast(),
            size,
            None,
        )
    };

    match result {
        Ok(()) => Ok(Some(provider_of(&info))),
        Err(error) if is_not_under_sync_root(&error) || is_filter_absent(&error) => Ok(None),
        Err(error) => Err(from_windows(
            OsOperation::QuerySyncRoot,
            path_target(folder),
            &error,
        )),
    } // End of match result.
} // End of fn query_provider.

/// The NUL-terminated path for the Cloud Files API: the ordinary form when it fits
/// `MAX_PATH`, the `\\?\` form otherwise.
fn api_path(folder: &Path) -> Vec<u16> {
    let verbatim: Vec<u16> = to_verbatim_wide(folder);
    let text: &[u16] = verbatim.split_last().map_or(&[], |(_, rest)| rest);
    let mut ordinary: Vec<u16> = without_verbatim_prefix(text);
    let fits = ordinary.len() < MAX_PATH_UNITS;

    if fits {
        ordinary.push(0);
        ordinary
    } else {
        verbatim
    }
} // End of fn api_path.

/// The provider from the Cloud Files answer (a display name, not a path).
fn provider_of(info: &CF_SYNC_ROOT_PROVIDER_INFO) -> SyncProvider {
    let name = from_wide_nul(&info.ProviderName);

    SyncProvider {
        name: name.to_string_lossy().into_owned(),
    }
} // End of fn provider_of.

/// True when the error says the path is not under any sync root.
fn is_not_under_sync_root(error: &windows::core::Error) -> bool {
    win32_from_hresult(error.code().0) == Some(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT.0)
} // End of fn is_not_under_sync_root.

/// True when the error says the volume has no Cloud Files filter, so no sync root.
fn is_filter_absent(error: &windows::core::Error) -> bool {
    win32_from_hresult(error.code().0) == Some(ERROR_INVALID_FUNCTION.0)
} // End of fn is_filter_absent.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_root_provider_name_is_read_up_to_the_nul() {
        let mut info = CF_SYNC_ROOT_PROVIDER_INFO::default();

        for (slot, unit) in info.ProviderName.iter_mut().zip("OneDrive".encode_utf16()) {
            *slot = unit;
        } // End of for slot.

        assert_eq!(provider_of(&info).name, "OneDrive");
    } // End of fn sync_root_provider_name_is_read_up_to_the_nul.

    #[test]
    fn sync_root_not_under_root_error_is_recognized() {
        let error = windows::core::Error::from(ERROR_CLOUD_FILE_NOT_UNDER_SYNC_ROOT);
        let other = windows::core::Error::from(windows::Win32::Foundation::ERROR_ACCESS_DENIED);

        let absent = windows::core::Error::from(ERROR_INVALID_FUNCTION);

        assert!(is_not_under_sync_root(&error));
        assert!(!is_not_under_sync_root(&other));
        assert!(is_filter_absent(&absent));
        assert!(!is_filter_absent(&other));
    } // End of fn sync_root_not_under_root_error_is_recognized.
} // End of mod tests.
