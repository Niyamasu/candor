//! The running-browser check that blocks the native whole-file route.
//!
//! A running browser holds its stores open and may write them back, so the native route
//! refuses while `chrome.exe`, `msedge.exe` or `firefox.exe` runs. A process listing that fails
//! blocks too: an unknown state is never treated as "closed".

use std::collections::{BTreeSet, HashSet};

use candor_os::{Browser, CancelToken, ProcessSample, ResourceProbe};

use super::PrivacyError;

/// Every browser part G knows, in a stable order.
const ALL_BROWSERS: [Browser; 3] = [Browser::Chrome, Browser::Edge, Browser::Firefox];

/// The process image name of `browser`.
#[must_use]
pub fn browser_image(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "chrome.exe",
        Browser::Edge => "msedge.exe",
        Browser::Firefox => "firefox.exe",
    } // End of match browser.
} // End of fn browser_image.

/// The browsers with at least one running process.
///
/// # Errors
///
/// [`PrivacyError::Os`] when the processes cannot be listed (or the listing was cancelled).
pub fn running_browsers(
    processes: &dyn ResourceProbe,
    cancel: &CancelToken,
) -> Result<BTreeSet<Browser>, PrivacyError> {
    let samples: Vec<ProcessSample> = processes.processes(cancel)?;
    let images: HashSet<String> = image_names(&samples);
    let running: BTreeSet<Browser> = ALL_BROWSERS
        .into_iter()
        .filter(|browser| images.contains(browser_image(*browser)))
        .collect();

    Ok(running)
} // End of fn running_browsers.

/// Succeeds only when none of `browsers` runs.
///
/// # Errors
///
/// [`PrivacyError::BrowserRunning`] naming the first running browser, or
/// [`PrivacyError::Os`] when the processes cannot be listed.
pub fn ensure_browsers_closed(
    browsers: &BTreeSet<Browser>,
    processes: &dyn ResourceProbe,
    cancel: &CancelToken,
) -> Result<(), PrivacyError> {
    'done: {
        let has_nothing_to_check = browsers.is_empty();

        if has_nothing_to_check {
            break 'done Ok(());
        } // End of if has_nothing_to_check.

        let running: BTreeSet<Browser> = running_browsers(processes, cancel)?;
        let first_running: Option<Browser> = browsers.intersection(&running).next().copied();

        match first_running {
            Some(browser) => Err(PrivacyError::BrowserRunning { browser }),
            None => Ok(()),
        } // End of match first_running.
    } // End of block 'done.
} // End of fn ensure_browsers_closed.

/// The lowercase image names in a process listing.
fn image_names(samples: &[ProcessSample]) -> HashSet<String> {
    samples
        .iter()
        .map(|sample| sample.info.image_name.to_lowercase())
        .collect()
} // End of fn image_names.
