//! Synthetic browser profiles for part G tests, built inside a [`Sandbox`] (never a real
//! profile).
//!
//! The files carry the real names and folder layout (Chromium `Network\Cookies`, `History`,
//! `Web Data`; Firefox `cookies.sqlite`, `places.sqlite`, `formhistory.sqlite`), their SQLite
//! companions and a few never-touched stores (bookmarks, passwords), with filler content:
//! tests check matching, routes and blocking, not SQLite parsing. [`browser_folders`] maps
//! `%LOCALAPPDATA%` and `%APPDATA%` to the sandbox's `Local` and `Roaming` folders, so
//! discovery and rule roots resolve to the synthetic profiles.

use std::path::{Path, PathBuf};

use candor_os::{Browser, KnownFolder};

use crate::fakes::FakeKnownFolders;
use crate::sandbox::{Sandbox, SandboxError};

/// The bytes of every synthetic store file.
const STORE_SIZE: u64 = 4_096;

/// The sandbox folder standing for `%LOCALAPPDATA%`.
pub const LOCAL_DIR: &str = "Local";

/// The sandbox folder standing for `%APPDATA%`.
pub const ROAMING_DIR: &str = "Roaming";

/// The store files of a Chromium profile, relative to the profile folder.
pub const CHROMIUM_FILES: &[&str] = &[
    "Network\\Cookies",
    "Network\\Cookies-journal",
    "History",
    "History-journal",
    "Web Data",
    "Web Data-journal",
    "Bookmarks",
    "Login Data",
];

/// The store files of a Firefox profile, relative to the profile folder.
pub const FIREFOX_FILES: &[&str] = &[
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "cookies.sqlite-shm",
    "places.sqlite",
    "places.sqlite-wal",
    "formhistory.sqlite",
    "logins.json",
    "key4.db",
];

/// One synthetic profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticProfile {
    /// The browser.
    pub browser: Browser,
    /// The profile folder.
    pub dir: PathBuf,
    /// Every store file created.
    pub files: Vec<PathBuf>,
} // End of struct SyntheticProfile.

/// The profile folder of `browser` named `name`, relative to the sandbox root (mirrors
/// `%LOCALAPPDATA%` and `%APPDATA%` layouts under `Local` and `Roaming`).
#[must_use]
pub fn profile_relative_dir(browser: Browser, name: &str) -> PathBuf {
    profiles_relative_root(browser).join(name)
} // End of fn profile_relative_dir.

/// The folder holding every profile of `browser`, relative to the sandbox root.
#[must_use]
pub fn profiles_relative_root(browser: Browser) -> PathBuf {
    let base: &str = match browser {
        Browser::Chrome => "Local\\Google\\Chrome\\User Data",
        Browser::Edge => "Local\\Microsoft\\Edge\\User Data",
        Browser::Firefox => "Roaming\\Mozilla\\Firefox\\Profiles",
    }; // End of match browser.

    PathBuf::from(base)
} // End of fn profiles_relative_root.

/// Known folders under `sandbox` whose `%LOCALAPPDATA%` and `%APPDATA%` are its `Local` and
/// `Roaming` folders (the other folders keep the [`FakeKnownFolders::under`] layout).
#[must_use]
pub fn browser_folders(sandbox: &Sandbox) -> FakeKnownFolders {
    let root: &Path = sandbox.path();

    FakeKnownFolders::under(root)
        .with_folder(KnownFolder::LocalAppData, root.join(LOCAL_DIR))
        .with_folder(KnownFolder::RoamingAppData, root.join(ROAMING_DIR))
} // End of fn browser_folders.

/// Creates a synthetic profile of `browser` named `name` inside `sandbox`.
///
/// # Errors
///
/// [`SandboxError`] when a file cannot be created inside the sandbox.
pub fn create_profile(
    sandbox: &Sandbox,
    browser: Browser,
    name: &str,
) -> Result<SyntheticProfile, SandboxError> {
    let relative_dir: PathBuf = profile_relative_dir(browser, name);
    let store_files: &[&str] = store_files_of(browser);
    let dir: PathBuf = sandbox.tree().dir(&relative_dir)?;
    let mut files: Vec<PathBuf> = Vec::with_capacity(store_files.len());

    for store in store_files {
        let created: PathBuf = sandbox.tree().file(relative_dir.join(store), STORE_SIZE)?;

        files.push(created);
    } // End of for store.

    Ok(SyntheticProfile {
        browser,
        dir,
        files,
    })
} // End of fn create_profile.

/// The store files created in a profile of `browser`.
fn store_files_of(browser: Browser) -> &'static [&'static str] {
    match browser {
        Browser::Chrome | Browser::Edge => CHROMIUM_FILES,
        Browser::Firefox => FIREFOX_FILES,
    } // End of match browser.
} // End of fn store_files_of.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::KnownFolders;

    #[test]
    fn firefox_profile_has_places_and_cookies() {
        let sandbox = Sandbox::new("browser-profiles-firefox").unwrap();
        let profile = create_profile(&sandbox, Browser::Firefox, "abc.default").unwrap();

        assert!(profile.dir.join("places.sqlite").is_file());
        assert!(profile.dir.join("cookies.sqlite-wal").is_file());
        assert_eq!(profile.files.len(), FIREFOX_FILES.len());
    } // End of fn firefox_profile_has_places_and_cookies.

    #[test]
    fn chromium_cookies_live_under_network() {
        let sandbox = Sandbox::new("browser-profiles-chrome").unwrap();
        let profile = create_profile(&sandbox, Browser::Chrome, "Default").unwrap();

        assert!(profile.dir.join("Network").join("Cookies").is_file());
        assert!(
            profile
                .dir
                .join("Network")
                .join("Cookies-journal")
                .is_file()
        );
    } // End of fn chromium_cookies_live_under_network.

    #[test]
    fn browser_folders_point_at_the_profile_roots() {
        let sandbox = Sandbox::new("browser-profiles-folders").unwrap();
        let folders = browser_folders(&sandbox);
        let local: PathBuf = folders.path(KnownFolder::LocalAppData).unwrap();

        assert_eq!(local, sandbox.path().join(LOCAL_DIR));
        assert!(profiles_relative_root(Browser::Edge).starts_with(LOCAL_DIR));
        assert!(profiles_relative_root(Browser::Firefox).starts_with(ROAMING_DIR));
    } // End of fn browser_folders_point_at_the_profile_roots.
} // End of mod tests.
