//! OS-neutral traits for privacy cleaning (PLAN.md part G).
//!
//! - [`BrowserPageLauncher`]: opens a browser's own clear-data page, the default route; the
//!   browser does the selective, schema-safe work.
//! - [`RecentListsCleaner`]: the shell's recent-documents list and one application's Jump Lists
//!   (pinned items stay).
//! - [`SecureOverwriter`]: overwrites a file's content in place before it is removed; offered
//!   only on hard disks (on SSDs wear levelling keeps old cells, NIST SP 800-88).
//!
//! Contract for every implementation: nothing here runs without a confirmed privacy plan built
//! in `candor-core`; no implementation opens a network connection, follows a reparse point or
//! downloads a cloud-only file.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Browser, CancelToken, OsError, WideText};

/// Opens a browser's own clear-data page.
pub trait BrowserPageLauncher: Send + Sync {
    /// Starts `browser` on its clear-data page (for example `chrome://settings/clearBrowserData`).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `OpenBrowserPage`; kind `NotFound` when the browser is not
    /// installed.
    fn open_clear_data_page(&self, browser: Browser) -> Result<(), OsError>;
} // End of trait BrowserPageLauncher.

/// Clears the shell's recent lists.
pub trait RecentListsCleaner: Send + Sync {
    /// Clears the recent-documents list (`SHAddToRecentDocs` with a null item).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ClearRecentDocuments`.
    fn clear_recent_documents(&self) -> Result<(), OsError>;

    /// Clears the Recent and Frequent Jump List entries of one application
    /// (`IApplicationDestinations::RemoveAllDestinations`); pinned items stay.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ClearJumpLists`.
    fn clear_jump_lists(&self, app_id: &WideText) -> Result<(), OsError>;
} // End of trait RecentListsCleaner.

/// What one in-place overwrite did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OverwriteReport {
    /// Bytes written over the file's content (its logical size).
    pub bytes_written: u64,
} // End of struct OverwriteReport.

/// Overwrites a file's content in place (one pass, flushed to the device).
pub trait SecureOverwriter: Send + Sync {
    /// Overwrites the content of the regular file at `path`, opened without following reparse
    /// points; refuses cloud placeholders, files in use and anything that is not a plain file.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `OverwriteFile` (kind `ReparseNotFollowed`, `CloudNotExpanded`,
    /// `SharingViolation`, `Cancelled` or the OS failure).
    fn overwrite(&self, path: &Path, cancel: &CancelToken) -> Result<OverwriteReport, OsError>;
} // End of trait SecureOverwriter.

/// The browser's own clear-data page: `chrome://settings/clearBrowserData`,
/// `edge://settings/clearBrowserData` or `about:preferences#privacy`. Whether each browser opens
/// its internal page when the address is passed on the command line is (unverified) until the
/// VM job runs it.
#[must_use]
pub fn clear_data_url(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "chrome://settings/clearBrowserData",
        Browser::Edge => "edge://settings/clearBrowserData",
        Browser::Firefox => "about:preferences#privacy",
    } // End of match browser.
} // End of fn clear_data_url.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_browser_has_its_own_local_page() {
        assert!(clear_data_url(Browser::Chrome).starts_with("chrome://"));
        assert!(clear_data_url(Browser::Edge).starts_with("edge://"));
        assert!(clear_data_url(Browser::Firefox).starts_with("about:"));
    } // End of fn every_browser_has_its_own_local_page.
} // End of mod tests.
