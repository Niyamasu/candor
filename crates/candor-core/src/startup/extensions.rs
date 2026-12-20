//! Browser extensions as startup items (PLAN.md D.1): read from the profile files only,
//! never changed. Each item says how to open the browser's own extensions page.

use std::collections::BTreeSet;

use candor_fs_parsers::FormatError;
use candor_fs_parsers::browser_ext::{self, ExtensionRecord};
use candor_os::{
    Browser, BrowserFileKind, BrowserProfileFile, Limitation, LimitationSeverity, Message,
    StartupScope, WideText,
};

use super::ids;
use super::model::{
    ItemControl, ItemState, Publisher, StartupItem, StartupItemId, StartupItemKind,
};
use super::risk::RiskSubject;
use super::text::{item_id, os_text_exact};

/// The items and limitations found in browser profile files.
#[derive(Debug, Default)]
pub(crate) struct ExtensionScan {
    /// One item per (browser, profile, extension id).
    pub(crate) items: Vec<StartupItem>,
    /// Files that could not be understood.
    pub(crate) limitations: Vec<Limitation>,
} // End of struct ExtensionScan.

/// Turns profile files into extension items; an extension listed in both `Preferences` and
/// `Secure Preferences` appears once (the first file wins).
#[must_use]
pub(crate) fn scan_extensions(files: &[BrowserProfileFile]) -> ExtensionScan {
    let mut scan = ExtensionScan::default();
    let mut seen: BTreeSet<StartupItemId> = BTreeSet::new();

    for file in files {
        match parse_file(file) {
            Ok(records) => {
                for record in &records {
                    let item: StartupItem = extension_item(file, record);
                    let is_new = seen.insert(item.id.clone());

                    if is_new {
                        scan.items.push(item);
                    } // End of if is_new.
                } // End of for record.
            }
            Err(_) => scan.limitations.push(unreadable_file(file.browser)),
        } // End of match parse_file.
    } // End of for file.

    scan
} // End of fn scan_extensions.

/// The extension records of one profile file.
fn parse_file(file: &BrowserProfileFile) -> Result<Vec<ExtensionRecord>, FormatError> {
    match file.kind {
        BrowserFileKind::Preferences | BrowserFileKind::SecurePreferences => {
            browser_ext::chromium_extensions(&file.bytes)
        }
        BrowserFileKind::FirefoxExtensions => browser_ext::firefox_extensions(&file.bytes),
    } // End of match file.kind.
} // End of fn parse_file.

/// One extension item (Review, reported only).
fn extension_item(file: &BrowserProfileFile, record: &ExtensionRecord) -> StartupItem {
    let name = WideText::from_str_units(&record.id);
    let profile: String = file
        .profile_dir
        .file_name()
        .map(os_text_exact)
        .unwrap_or_default();
    let prefix: String = format!("extension:{}:{profile}", browser_tag(file.browser));
    let display_name: String = record.name.clone().unwrap_or_else(|| record.id.clone());
    let control = ItemControl::ReportOnly {
        why: Message::new(ids::REPORT_ONLY_EXTENSION),
        how: Some(Message::new(how_to_open(file.browser))),
    };

    StartupItem {
        id: item_id(&prefix, &name),
        kind: StartupItemKind::BrowserExtension,
        scope: StartupScope::User,
        name,
        display_name,
        command: None,
        target: None,
        publisher: Publisher::NotApplicable,
        state: ItemState::Extension {
            enabled: record.enabled,
        },
        risk: RiskSubject::BrowserExtension.risk(),
        control,
        notes: Vec::new(),
    }
} // End of fn extension_item.

/// The short browser name used in ids.
fn browser_tag(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "chrome",
        Browser::Edge => "edge",
        Browser::Firefox => "firefox",
    } // End of match browser.
} // End of fn browser_tag.

/// The message saying how to open the browser's extensions page.
fn how_to_open(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => ids::HOW_EXTENSION_CHROME,
        Browser::Edge => ids::HOW_EXTENSION_EDGE,
        Browser::Firefox => ids::HOW_EXTENSION_FIREFOX,
    } // End of match browser.
} // End of fn how_to_open.

/// The limitation for a profile file that could not be understood.
fn unreadable_file(browser: Browser) -> Limitation {
    let what = Message::new(ids::LIMIT_BROWSER_FILE).with_arg("browser", browser_tag(browser));
    let why = Message::new(ids::LIMIT_BROWSER_FILE_WHY);

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn unreadable_file.
