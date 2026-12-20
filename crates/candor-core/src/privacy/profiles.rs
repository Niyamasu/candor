//! Browser profile discovery from the candidate folders, read-only.
//!
//! Candidates: Chrome `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>`, Edge
//! `%LOCALAPPDATA%\Microsoft\Edge\User Data\<profile>` (Chromium profiles are `Default` and
//! `Profile <n>`), and Firefox `%APPDATA%\Mozilla\Firefox\Profiles\<name>`. A missing folder
//! means the browser is not installed. A profile folder that is a junction, link or cloud
//! placeholder, or whose name is not Unicode or not one plain folder name, is skipped: its name
//! would become a rule root. [`profiles_from_browser_files`] reads the same profiles from the
//! existing `StartupStore::browser_files` listing.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use candor_os::{
    Browser, BrowserProfileFile, CancelToken, DirListing, EntryKind, EntryMetadata, KnownFolder,
    KnownFolders, OsErrorKind, VolumeSource,
};

use super::{BrowserProfile, PrivacyError};

/// The Chromium default profile folder.
const CHROMIUM_DEFAULT_PROFILE: &str = "Default";

/// The prefix of the other Chromium profile folders (`Profile 1`, `Profile 2`, ...).
const CHROMIUM_PROFILE_PREFIX: &str = "Profile ";

/// Characters that never appear in an accepted profile name (separators, the root braces,
/// glob and stream characters).
const FORBIDDEN_NAME_CHARS: &[char] = &[
    '\\', '/', ':', '{', '}', '*', '?', '[', ']', '"', '<', '>', '|',
];

/// The candidate profile roots of every browser, resolved through the known folders.
///
/// # Errors
///
/// [`PrivacyError::Os`] when `%LOCALAPPDATA%` or `%APPDATA%` cannot be resolved.
pub fn profile_roots(folders: &dyn KnownFolders) -> Result<Vec<(Browser, PathBuf)>, PrivacyError> {
    let local: PathBuf = folders.path(KnownFolder::LocalAppData)?;
    let roaming: PathBuf = folders.path(KnownFolder::RoamingAppData)?;
    let chrome: PathBuf = local.join("Google").join("Chrome").join("User Data");
    let edge: PathBuf = local.join("Microsoft").join("Edge").join("User Data");
    let firefox: PathBuf = roaming.join("Mozilla").join("Firefox").join("Profiles");

    Ok(vec![
        (Browser::Chrome, chrome),
        (Browser::Edge, edge),
        (Browser::Firefox, firefox),
    ])
} // End of fn profile_roots.

/// Every profile found in the candidate folders, ordered by browser then name.
///
/// # Errors
///
/// [`PrivacyError::Os`] when a known folder cannot be resolved or a candidate folder exists but
/// cannot be listed (kind `Cancelled` when `cancel` fired).
pub fn discover_profiles(
    volume: &dyn VolumeSource,
    folders: &dyn KnownFolders,
    cancel: &CancelToken,
) -> Result<Vec<BrowserProfile>, PrivacyError> {
    let mut profiles: Vec<BrowserProfile> = Vec::new();

    for (browser, root) in profile_roots(folders)? {
        let found: Vec<BrowserProfile> = profiles_in(volume, browser, &root, cancel)?;

        profiles.extend(found);
    } // End of for root.

    profiles.sort_by(|left, right| (left.browser, &left.name).cmp(&(right.browser, &right.name)));
    Ok(profiles)
} // End of fn discover_profiles.

/// The profiles named by a `StartupStore::browser_files` listing (one per profile folder).
#[must_use]
pub fn profiles_from_browser_files(files: &[BrowserProfileFile]) -> Vec<BrowserProfile> {
    let unique: BTreeSet<(Browser, PathBuf)> = files
        .iter()
        .map(|file| (file.browser, file.profile_dir.clone()))
        .collect();

    unique
        .into_iter()
        .filter_map(|(browser, dir)| profile_from_dir(browser, dir))
        .collect()
} // End of fn profiles_from_browser_files.

/// True when `name` is a profile folder name of `browser` that may become part of a rule root.
#[must_use]
pub fn is_profile_name(browser: Browser, name: &str) -> bool {
    let is_plain = is_plain_segment(name);
    let fits_browser = match browser {
        Browser::Chrome | Browser::Edge => is_chromium_profile_name(name),
        Browser::Firefox => true,
    }; // End of match browser.

    is_plain && fits_browser
} // End of fn is_profile_name.

/// The profiles directly under `root`; none when `root` does not exist.
fn profiles_in(
    volume: &dyn VolumeSource,
    browser: Browser,
    root: &Path,
    cancel: &CancelToken,
) -> Result<Vec<BrowserProfile>, PrivacyError> {
    let listed = volume.read_dir(root, cancel);
    let listing: DirListing = match listed {
        Ok(listing) => listing,
        Err(error) if error.kind() == OsErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(PrivacyError::Os(error)),
    }; // End of match listed.

    let profiles: Vec<BrowserProfile> = listing
        .entries
        .iter()
        .filter_map(|entry| profile_from_entry(browser, root, entry))
        .collect();

    Ok(profiles)
} // End of fn profiles_in.

/// The profile of one listing entry, when it is a plain folder with a profile name.
fn profile_from_entry(
    browser: Browser,
    root: &Path,
    entry: &EntryMetadata,
) -> Option<BrowserProfile> {
    let is_plain_folder = entry.kind() == EntryKind::Directory;
    let name: &str = entry.name.to_str()?;
    let is_profile = is_plain_folder && is_profile_name(browser, name);

    is_profile.then(|| BrowserProfile {
        browser,
        dir: root.join(&entry.name),
        name: name.to_owned(),
    })
} // End of fn profile_from_entry.

/// The profile of a folder path, when its last component is a profile name.
fn profile_from_dir(browser: Browser, dir: PathBuf) -> Option<BrowserProfile> {
    let name: String = dir.file_name()?.to_str()?.to_owned();
    let is_profile = is_profile_name(browser, &name);

    is_profile.then_some(BrowserProfile { browser, dir, name })
} // End of fn profile_from_dir.

/// True for `Default` and `Profile <digits>`.
fn is_chromium_profile_name(name: &str) -> bool {
    let is_default = name == CHROMIUM_DEFAULT_PROFILE;
    let number: Option<&str> = name.strip_prefix(CHROMIUM_PROFILE_PREFIX);
    let is_numbered = number
        .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()));

    is_default || is_numbered
} // End of fn is_chromium_profile_name.

/// True for one plain folder name: not empty, not `.` or `..`, no separator, root brace, glob,
/// stream or control character, and no trailing dot or space (which Win32 would trim).
fn is_plain_segment(name: &str) -> bool {
    let is_empty = name.is_empty();
    let is_dot_name = name == "." || name == "..";
    let has_forbidden = name
        .chars()
        .any(|c| FORBIDDEN_NAME_CHARS.contains(&c) || c.is_control());
    let has_trimmed_end = name.ends_with(['.', ' ']);

    !(is_empty || is_dot_name || has_forbidden || has_trimmed_end)
} // End of fn is_plain_segment.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_profiles_are_default_and_numbered_only() {
        assert!(is_profile_name(Browser::Chrome, "Default"));
        assert!(is_profile_name(Browser::Edge, "Profile 12"));
        assert!(!is_profile_name(Browser::Chrome, "Profile "));
        assert!(!is_profile_name(Browser::Chrome, "System Profile"));
        assert!(!is_profile_name(Browser::Chrome, "ShaderCache"));
    }

    #[test]
    fn names_that_could_change_a_rule_root_are_refused() {
        assert!(is_profile_name(Browser::Firefox, "abc123.default-release"));
        for name in [
            "", ".", "..", "a\\b", "a/b", "{x}", "a*", "x.", "x ", "a:b", "a\u{1}",
        ] {
            assert!(!is_profile_name(Browser::Firefox, name), "{name:?}");
        }
    }
}
