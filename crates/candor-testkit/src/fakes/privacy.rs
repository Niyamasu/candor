//! In-memory fakes of the part G traits: [`FakePrivacy`] implements [`BrowserPageLauncher`],
//! [`RecentListsCleaner`] and [`SecureOverwriter`], records every call and never touches the
//! real system (no browser starts, no shell list changes, no byte is written).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{
    Browser, BrowserPageLauncher, CancelToken, OsError, OsErrorKind, OsOperation, OsTarget,
    OverwriteReport, RecentListsCleaner, SecureOverwriter, WideText,
};

/// One call a [`FakePrivacy`] received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyCall {
    /// `open_clear_data_page(browser)`.
    OpenPage(Browser),
    /// `clear_recent_documents()`.
    ClearRecentDocuments,
    /// `clear_jump_lists(app_id)`.
    ClearJumpLists(WideText),
    /// `overwrite(path)`.
    Overwrite(PathBuf),
} // End of enum PrivacyCall.

/// The state of [`FakePrivacy`].
#[derive(Debug, Default)]
struct PrivacyState {
    installed: BTreeSet<Browser>,
    file_sizes: Vec<(PathBuf, u64)>,
    calls: Vec<PrivacyCall>,
} // End of struct PrivacyState.

/// A scripted privacy back end.
#[derive(Debug, Default)]
pub struct FakePrivacy {
    state: Mutex<PrivacyState>,
} // End of struct FakePrivacy.

/// Locks `mutex`, keeping the data after a panic in another test thread.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
} // End of fn lock.

impl FakePrivacy {
    /// A fake with no browser installed and no overwritable file.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Marks `browser` as installed, so its page opens.
    #[must_use]
    pub fn with_browser(self, browser: Browser) -> Self {
        lock(&self.state).installed.insert(browser);
        self
    } // End of fn with_browser.

    /// Lets `overwrite(path)` succeed and report `size` bytes.
    #[must_use]
    pub fn with_file(self, path: impl Into<PathBuf>, size: u64) -> Self {
        lock(&self.state).file_sizes.push((path.into(), size));
        self
    } // End of fn with_file.

    /// Every call received, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<PrivacyCall> {
        lock(&self.state).calls.clone()
    } // End of fn calls.

    /// Records `call`.
    fn record(&self, call: PrivacyCall) {
        lock(&self.state).calls.push(call);
    } // End of fn record.
} // End of impl FakePrivacy.

impl BrowserPageLauncher for FakePrivacy {
    fn open_clear_data_page(&self, browser: Browser) -> Result<(), OsError> {
        self.record(PrivacyCall::OpenPage(browser));

        let is_installed = lock(&self.state).installed.contains(&browser);

        if is_installed {
            Ok(())
        } else {
            Err(OsError::new(
                OsOperation::OpenBrowserPage,
                OsTarget::System,
                OsErrorKind::NotFound,
            ))
        } // End of if is_installed.
    } // End of fn open_clear_data_page.
} // End of impl BrowserPageLauncher for FakePrivacy.

impl RecentListsCleaner for FakePrivacy {
    fn clear_recent_documents(&self) -> Result<(), OsError> {
        self.record(PrivacyCall::ClearRecentDocuments);
        Ok(())
    } // End of fn clear_recent_documents.

    fn clear_jump_lists(&self, app_id: &WideText) -> Result<(), OsError> {
        self.record(PrivacyCall::ClearJumpLists(app_id.clone()));
        Ok(())
    } // End of fn clear_jump_lists.
} // End of impl RecentListsCleaner for FakePrivacy.

impl SecureOverwriter for FakePrivacy {
    fn overwrite(&self, path: &Path, cancel: &CancelToken) -> Result<OverwriteReport, OsError> {
        self.record(PrivacyCall::Overwrite(path.to_path_buf()));

        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::OverwriteFile,
                OsTarget::Path(path.to_path_buf()),
            ));
        } // End of if is_cancelled.

        let size: Option<u64> = lock(&self.state)
            .file_sizes
            .iter()
            .find(|(known, _)| known == path)
            .map(|(_, size)| *size);

        size.map(|bytes_written| OverwriteReport { bytes_written })
            .ok_or_else(|| {
                OsError::new(
                    OsOperation::OverwriteFile,
                    OsTarget::Path(path.to_path_buf()),
                    OsErrorKind::NotFound,
                )
            })
    } // End of fn overwrite.
} // End of impl SecureOverwriter for FakePrivacy.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_opens_only_for_an_installed_browser() {
        let fake = FakePrivacy::new().with_browser(Browser::Edge);

        assert!(fake.open_clear_data_page(Browser::Edge).is_ok());
        assert!(fake.open_clear_data_page(Browser::Chrome).is_err());
        assert_eq!(fake.calls().len(), 2);
    } // End of fn page_opens_only_for_an_installed_browser.

    #[test]
    fn overwrite_reports_the_scripted_size_and_refuses_unknown_files() {
        let fake = FakePrivacy::new().with_file("X:\\a.bin", 10);
        let cancel = CancelToken::new();

        let report = fake.overwrite(Path::new("X:\\a.bin"), &cancel).unwrap();

        assert_eq!(report.bytes_written, 10);
        assert!(fake.overwrite(Path::new("X:\\b.bin"), &cancel).is_err());
    } // End of fn overwrite_reports_the_scripted_size_and_refuses_unknown_files.
} // End of mod tests.
