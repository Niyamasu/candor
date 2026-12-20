//! The privacy matcher: which browser files the native whole-file route may name.
//!
//! Only whole cookie stores qualify (Chromium `Network\Cookies` with its rollback journal,
//! Firefox `cookies.sqlite` with its write-ahead log and shared-memory index). History,
//! bookmarks, form data and passwords share files with other data or are irreplaceable, so
//! [`NEVER_WHOLE_FILE`] lists them, companions included, and no native plan may hold them.
//! Names compare case-insensitively, as Windows does.

use std::ffi::OsStr;
use std::path::Path;

use candor_os::Browser;

use super::BrowserProfile;
use crate::cleaning::path_compare::ComparablePath;

/// The cookie store files of a Chromium profile (Chrome, Edge), relative to the profile.
pub const CHROMIUM_COOKIE_FILES: &[&str] = &["Network\\Cookies", "Network\\Cookies-journal"];

/// The cookie store files of a Firefox profile, relative to the profile.
pub const FIREFOX_COOKIE_FILES: &[&str] =
    &["cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm"];

/// Store files no whole-file rule may ever match: history (`places.sqlite` also holds Firefox
/// bookmarks), form data, bookmarks, passwords and their keys. Their SQLite companions
/// (the `-journal`, `-wal` and `-shm` files) are refused too.
pub const NEVER_WHOLE_FILE: &[&str] = &[
    "History",
    "Web Data",
    "Bookmarks",
    "Login Data",
    "places.sqlite",
    "formhistory.sqlite",
    "favicons.sqlite",
    "logins.json",
    "key4.db",
];

/// The SQLite companion suffixes (rollback journal, write-ahead log, shared-memory index).
const COMPANION_SUFFIXES: &[&str] = &["-journal", "-wal", "-shm"];

/// The cookie store files of `browser`, relative to its profile folder.
#[must_use]
pub fn cookie_files(browser: Browser) -> &'static [&'static str] {
    match browser {
        Browser::Chrome | Browser::Edge => CHROMIUM_COOKIE_FILES,
        Browser::Firefox => FIREFOX_COOKIE_FILES,
    } // End of match browser.
} // End of fn cookie_files.

/// True when `relative` (a path inside a `browser` profile) is one of its cookie store files.
#[must_use]
pub fn is_cookie_store(browser: Browser, relative: &Path) -> bool {
    let parts: Vec<String> = ComparablePath::new(relative).parts().to_vec();

    is_cookie_store_parts(browser, &parts)
} // End of fn is_cookie_store.

/// True when `name` (one file name) is a never-whole-file store or one of its companions.
#[must_use]
pub fn is_never_whole_file(name: &OsStr) -> bool {
    let lowered: String = name.to_string_lossy().to_lowercase();
    let base: &str = strip_companion(&lowered);

    NEVER_WHOLE_FILE
        .iter()
        .any(|never| never.eq_ignore_ascii_case(base))
} // End of fn is_never_whole_file.

/// True when `path` lies inside `profile`'s folder, is one of its cookie store files and is
/// not a never-whole-file store.
#[must_use]
pub fn is_profile_cookie_store(profile: &BrowserProfile, path: &Path) -> bool {
    let item: ComparablePath = ComparablePath::new(path);
    let folder: ComparablePath = ComparablePath::new(&profile.dir);
    let is_inside = !item.is_device() && !item.is_relative() && item.is_within(&folder);
    let relative: &[String] = item.parts().get(folder.parts().len()..).unwrap_or_default();
    let is_store = is_inside && is_cookie_store_parts(profile.browser, relative);
    let is_never = path.file_name().is_none_or(is_never_whole_file);

    is_store && !is_never
} // End of fn is_profile_cookie_store.

/// True when the lowercase components `parts` name one cookie store file of `browser`.
fn is_cookie_store_parts(browser: Browser, parts: &[String]) -> bool {
    cookie_files(browser)
        .iter()
        .any(|allowed| same_parts(allowed, parts))
} // End of fn is_cookie_store_parts.

/// True when the `\`-separated `allowed` path equals the lowercase components `parts`.
fn same_parts(allowed: &str, parts: &[String]) -> bool {
    let allowed_parts: Vec<String> = allowed.split('\\').map(str::to_lowercase).collect();

    allowed_parts.as_slice() == parts
} // End of fn same_parts.

/// `name` without one SQLite companion suffix.
fn strip_companion(name: &str) -> &str {
    COMPANION_SUFFIXES
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name)
} // End of fn strip_companion.

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn cookie_stores_match_case_insensitively_and_nothing_else_does() {
        assert!(is_cookie_store(
            Browser::Chrome,
            Path::new("Network\\Cookies")
        ));
        assert!(is_cookie_store(
            Browser::Edge,
            Path::new("network\\cookies-JOURNAL")
        ));
        assert!(is_cookie_store(
            Browser::Firefox,
            Path::new("cookies.sqlite-wal")
        ));
        assert!(!is_cookie_store(Browser::Chrome, Path::new("History")));
        assert!(!is_cookie_store(Browser::Chrome, Path::new("Cookies")));
        assert!(!is_cookie_store(
            Browser::Firefox,
            Path::new("places.sqlite")
        ));
        assert!(!is_cookie_store(
            Browser::Firefox,
            Path::new("x\\cookies.sqlite")
        ));
    }

    #[test]
    fn history_form_data_and_their_companions_are_never_whole_files() {
        for name in [
            "History",
            "history-journal",
            "Web Data",
            "places.sqlite",
            "places.sqlite-wal",
            "formhistory.sqlite",
            "formhistory.sqlite-shm",
        ] {
            assert!(is_never_whole_file(OsStr::new(name)), "{name}");
        }
        assert!(!is_never_whole_file(OsStr::new("Cookies")));
        assert!(!is_never_whole_file(OsStr::new("cookies.sqlite")));
    }

    #[test]
    fn a_store_counts_only_inside_its_own_profile() {
        let profile = BrowserProfile {
            browser: Browser::Chrome,
            dir: PathBuf::from("X:\\Data\\User Data\\Default"),
            name: "Default".to_owned(),
        };

        assert!(is_profile_cookie_store(
            &profile,
            Path::new("x:\\data\\user data\\default\\Network\\Cookies")
        ));
        assert!(!is_profile_cookie_store(
            &profile,
            Path::new("X:\\Data\\User Data\\Profile 1\\Network\\Cookies")
        ));
        assert!(!is_profile_cookie_store(
            &profile,
            Path::new("X:\\Data\\User Data\\Default\\History")
        ));
        assert!(!is_profile_cookie_store(
            &profile,
            Path::new("\\\\.\\X:\\Data\\User Data\\Default\\Network\\Cookies")
        ));
    }
}
