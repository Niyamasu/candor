//! Privacy cleaning (PLAN.md part G), off by default.
//!
//! Every item is a separate choice, never pre-selected, and its confirmation states first what
//! will be lost ([`PrivacyItem::loss`]). Routes, in order of preference:
//!
//! 1. [`PrivacyRoute::BrowserPage`] (the default): open the browser's own clear-data page; the
//!    browser does the selective, schema-safe work ([`open_clear_data_page`]).
//! 2. [`PrivacyRoute::NativeWholeFile`]: quarantine whole files that hold only that data
//!    (cookies), with the browser closed, through the Phase 2 plan, confirm and execute
//!    pipeline ([`native`]). `places.sqlite` (history **and** bookmarks), `History`,
//!    `Web Data` and `formhistory.sqlite` never match a whole-file rule ([`stores`]).
//! 3. [`PrivacyRoute::OsMechanism`]: the shell's own calls for recent lists ([`recent`]).
//!
//! Profiles come from the candidate folders ([`profiles`]); a running browser blocks the native
//! route ([`running`]). Secure overwrite is offered only on hard disks ([`is_overwrite_offered`],
//! [`overwrite`]); on SSDs the interface states why it cannot be guaranteed and recommends
//! full-disk encryption or the drive's sanitize command.

pub mod native;
pub mod overwrite;
pub mod profiles;
pub mod recent;
pub mod running;
pub mod stores;

use std::path::PathBuf;

use candor_os::{Browser, BrowserPageLauncher, DriveMedia, Message, OsError, ToMessage};
use candor_rules::RuleSetError;

use crate::cleaning::PlanError;

pub use native::{
    NOTE_WHY_ID, PRIVACY_RULES, browser_of_rule, build_native_plan, cookie_rule_id,
    is_note_limitation, native_plan_notes, native_rules, note_limitations, plan_browsers,
    privacy_rule_set, recheck_before_execution,
};
pub use overwrite::{OverwriteGuards, overwrite_file, overwrite_limit_message};
pub use profiles::{
    discover_profiles, is_profile_name, profile_roots, profiles_from_browser_files,
};
pub use recent::{EXPLORER_APP_ID, clear_recent_item};
pub use running::{browser_image, ensure_browsers_closed, running_browsers};
pub use stores::{
    CHROMIUM_COOKIE_FILES, FIREFOX_COOKIE_FILES, NEVER_WHOLE_FILE, cookie_files, is_cookie_store,
    is_never_whole_file, is_profile_cookie_store,
};

/// What kind of data an item removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PrivacyItemKind {
    /// Cookies (sign-outs follow).
    Cookies,
    /// Browsing history (in Firefox it shares `places.sqlite` with bookmarks).
    History,
    /// Saved form entries (autofill).
    FormData,
    /// The shell's recent-documents list.
    RecentDocuments,
    /// Recent and Frequent Jump List entries (pinned items stay).
    JumpLists,
} // End of enum PrivacyItemKind.

/// How an item can be cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrivacyRoute {
    /// Open this browser's own clear-data page (the default route).
    BrowserPage(Browser),
    /// Quarantine whole files that hold only this data; the browser must be closed.
    NativeWholeFile,
    /// The shell's own call (recent lists).
    OsMechanism,
} // End of enum PrivacyRoute.

/// One browser profile folder found on this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfile {
    /// The browser.
    pub browser: Browser,
    /// The profile folder (`...\User Data\Default`, `...\Profiles\<name>`).
    pub dir: PathBuf,
    /// The profile's display name (its folder name; only Unicode, plain one-segment names are
    /// accepted, see [`is_profile_name`]).
    pub name: String,
} // End of struct BrowserProfile.

/// One privacy item the user may choose.
#[derive(Debug, Clone, PartialEq)]
pub struct PrivacyItem {
    /// A stable id, such as `chrome.Default.cookies` or `windows.recent-documents`.
    pub id: String,
    /// The data kind.
    pub kind: PrivacyItemKind,
    /// The profile, for browser items.
    pub profile: Option<BrowserProfile>,
    /// The routes offered, default first.
    pub routes: Vec<PrivacyRoute>,
    /// What will be lost, shown before anything else.
    pub loss: Message,
    /// Limits shown with the item (for example "only the browser's page clears this").
    pub notes: Vec<Message>,
} // End of struct PrivacyItem.

impl PrivacyItem {
    /// True when `route` is offered for this item.
    #[must_use]
    pub fn offers(&self, route: PrivacyRoute) -> bool {
        self.routes.contains(&route)
    } // End of fn offers.

    /// The browser of a browser item.
    #[must_use]
    pub fn browser(&self) -> Option<Browser> {
        self.profile.as_ref().map(|profile| profile.browser)
    } // End of fn browser.
} // End of impl PrivacyItem.

/// Why a privacy action was refused or failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PrivacyError {
    /// The item id is not among the discovered items.
    #[error("privacy item {id} is unknown")]
    UnknownItem {
        /// The item id.
        id: String,
    },
    /// The route is not offered for the item.
    #[error("route not offered for privacy item {id}")]
    RouteNotOffered {
        /// The item id.
        id: String,
    },
    /// No item was chosen.
    #[error("no privacy item was chosen")]
    NoItemsChosen,
    /// The browser is running, so its files are in use (native route refused).
    #[error("{browser:?} is running")]
    BrowserRunning {
        /// The browser.
        browser: Browser,
    },
    /// A profile name is not one plain folder name, so no rule root is built from it.
    #[error("profile name {name} is not a plain folder name")]
    UnsafeProfileName {
        /// The profile name.
        name: String,
    },
    /// The embedded privacy rules lack a usable rule (a build defect).
    #[error("privacy rule {rule_id} is missing or not usable")]
    RuleMissing {
        /// The rule id.
        rule_id: String,
    },
    /// The embedded privacy rule file did not load (a build defect).
    #[error("the privacy rules did not load")]
    Rules(#[source] RuleSetError),
    /// A plan line is not a whole cookie store of a chosen profile, or is not Review,
    /// quarantined and unselected; the whole plan is refused.
    #[error("plan line {path:?} is not a whole cookie store of a chosen profile")]
    PlanLineRefused {
        /// The line's path.
        path: PathBuf,
    },
    /// Overwrite was asked for on a drive that is not a hard disk.
    #[error("secure overwrite is offered only on hard disks")]
    OverwriteNotOffered,
    /// The path lies in a protected area (or is a device or relative path).
    #[error("{path:?} is in a protected area")]
    Protected {
        /// The path.
        path: PathBuf,
    },
    /// The path is on the exclusion list.
    #[error("{path:?} is excluded")]
    Excluded {
        /// The path.
        path: PathBuf,
    },
    /// Building the plan failed.
    #[error(transparent)]
    Plan(#[from] PlanError),
    /// An OS call failed.
    #[error(transparent)]
    Os(#[from] OsError),
} // End of enum PrivacyError.

impl ToMessage for PrivacyError {
    fn to_message(&self) -> Message {
        match self {
            Self::UnknownItem { id } => {
                Message::new("privacy-error-unknown-item").with_arg("item", id.clone())
            }
            Self::RouteNotOffered { id } => {
                Message::new("privacy-error-route-not-offered").with_arg("item", id.clone())
            }
            Self::NoItemsChosen => Message::new("privacy-error-no-items"),
            Self::BrowserRunning { browser } => Message::new("privacy-error-browser-running")
                .with_arg("browser", browser_id(*browser)),
            Self::UnsafeProfileName { name } => {
                Message::new("privacy-error-profile-name").with_arg("name", name.clone())
            }
            Self::RuleMissing { rule_id } => {
                Message::new("privacy-error-rule-missing").with_arg("rule", rule_id.clone())
            }
            Self::Rules(_) => Message::new("privacy-error-rules"),
            Self::PlanLineRefused { path } => path_message("privacy-error-plan-line-refused", path),
            Self::OverwriteNotOffered => Message::new("privacy-error-overwrite-not-offered"),
            Self::Protected { path } => path_message("privacy-error-protected", path),
            Self::Excluded { path } => path_message("privacy-error-excluded", path),
            Self::Plan(error) => error.to_message(),
            Self::Os(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for PrivacyError.

/// A message `id` whose `path` argument is the path shown to the user (display only).
fn path_message(id: &'static str, path: &std::path::Path) -> Message {
    let shown: String = path.display().to_string();

    Message::new(id).with_arg("path", shown)
} // End of fn path_message.

/// The items offered for `profiles` plus the Windows recent lists, in a stable order; none is
/// selected, and each states its loss first.
#[must_use]
pub fn privacy_items(profiles: &[BrowserProfile]) -> Vec<PrivacyItem> {
    let mut items: Vec<PrivacyItem> = profiles.iter().flat_map(browser_items).collect();

    items.push(windows_item(
        PrivacyItemKind::RecentDocuments,
        "windows.recent-documents",
    ));
    items.push(windows_item(
        PrivacyItemKind::JumpLists,
        "windows.jump-lists",
    ));
    items
} // End of fn privacy_items.

/// The item with `id` among `items`.
///
/// # Errors
///
/// [`PrivacyError::UnknownItem`] when no item has that id.
pub fn find_item<'a>(items: &'a [PrivacyItem], id: &str) -> Result<&'a PrivacyItem, PrivacyError> {
    items
        .iter()
        .find(|item| item.id == id)
        .ok_or_else(|| PrivacyError::UnknownItem { id: id.to_owned() })
} // End of fn find_item.

/// Opens the browser's own clear-data page for `item` (the default route).
///
/// # Errors
///
/// [`PrivacyError::RouteNotOffered`] for an item without a browser page, else the launcher's
/// [`OsError`] (for example `NotFound` when the browser is not installed).
pub fn open_clear_data_page(
    item: &PrivacyItem,
    launcher: &dyn BrowserPageLauncher,
) -> Result<(), PrivacyError> {
    let page_browser: Option<Browser> = item.routes.iter().find_map(page_route_browser);
    let Some(browser) = page_browser else {
        return Err(PrivacyError::RouteNotOffered {
            id: item.id.clone(),
        });
    }; // End of let-else browser.

    launcher.open_clear_data_page(browser)?;
    Ok(())
} // End of fn open_clear_data_page.

/// The message stating what an item of `kind` loses.
#[must_use]
pub fn loss_message(kind: PrivacyItemKind) -> Message {
    let id: &'static str = match kind {
        PrivacyItemKind::Cookies => "privacy-loss-cookies",
        PrivacyItemKind::History => "privacy-loss-history",
        PrivacyItemKind::FormData => "privacy-loss-form-data",
        PrivacyItemKind::RecentDocuments => "privacy-loss-recent-documents",
        PrivacyItemKind::JumpLists => "privacy-loss-jump-lists",
    }; // End of match kind.

    Message::new(id)
} // End of fn loss_message.

/// The item's display name: the data kind, and for browser items the browser and profile.
#[must_use]
pub fn item_label(item: &PrivacyItem) -> Message {
    match &item.profile {
        Some(profile) => Message::new("privacy-item-browser")
            .with_arg("kind", kind_id(item.kind))
            .with_arg("browser", browser_id(profile.browser))
            .with_arg("profile", profile.name.clone()),
        None => Message::new("privacy-item-windows").with_arg("kind", kind_id(item.kind)),
    } // End of match profile.
} // End of fn item_label.

/// The id of a route as the frontend names it (`browser-page`, `native-whole-file`,
/// `os-mechanism`).
#[must_use]
pub fn route_id(route: PrivacyRoute) -> &'static str {
    match route {
        PrivacyRoute::BrowserPage(_) => "browser-page",
        PrivacyRoute::NativeWholeFile => "native-whole-file",
        PrivacyRoute::OsMechanism => "os-mechanism",
    } // End of match route.
} // End of fn route_id.

/// True when secure overwrite may be offered on a drive of `media` (hard disks only).
#[must_use]
pub fn is_overwrite_offered(media: Option<DriveMedia>) -> bool {
    media == Some(DriveMedia::Hdd)
} // End of fn is_overwrite_offered.

/// The Fluent selector id of a browser (`chrome`, `edge`, `firefox`).
#[must_use]
pub fn browser_id(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "chrome",
        Browser::Edge => "edge",
        Browser::Firefox => "firefox",
    } // End of match browser.
} // End of fn browser_id.

/// The browser of a page route.
fn page_route_browser(route: &PrivacyRoute) -> Option<Browser> {
    match route {
        PrivacyRoute::BrowserPage(browser) => Some(*browser),
        PrivacyRoute::NativeWholeFile | PrivacyRoute::OsMechanism => None,
    } // End of match route.
} // End of fn page_route_browser.

/// The items of one browser profile.
fn browser_items(profile: &BrowserProfile) -> Vec<PrivacyItem> {
    let page = PrivacyRoute::BrowserPage(profile.browser);
    let cookies_routes: Vec<PrivacyRoute> = vec![page, PrivacyRoute::NativeWholeFile];
    let page_only: Vec<PrivacyRoute> = vec![page];

    vec![
        browser_item(profile, PrivacyItemKind::Cookies, cookies_routes),
        browser_item(profile, PrivacyItemKind::History, page_only.clone()),
        browser_item(profile, PrivacyItemKind::FormData, page_only),
    ]
} // End of fn browser_items.

/// One browser item.
fn browser_item(
    profile: &BrowserProfile,
    kind: PrivacyItemKind,
    routes: Vec<PrivacyRoute>,
) -> PrivacyItem {
    let id: String = format!(
        "{}.{}.{}",
        browser_id(profile.browser),
        profile.name,
        kind_id(kind)
    );

    PrivacyItem {
        id,
        kind,
        profile: Some(profile.clone()),
        routes,
        loss: loss_message(kind),
        notes: browser_notes(profile.browser, kind),
    }
} // End of fn browser_item.

/// The limits shown with a browser item.
fn browser_notes(browser: Browser, kind: PrivacyItemKind) -> Vec<Message> {
    let browser_arg: &'static str = browser_id(browser);

    match kind {
        PrivacyItemKind::Cookies => vec![
            Message::new("privacy-note-browser-page"),
            Message::new("privacy-note-native-cookies").with_arg("browser", browser_arg),
        ],
        PrivacyItemKind::History if browser == Browser::Firefox => {
            vec![Message::new("privacy-note-firefox-places")]
        }
        PrivacyItemKind::History | PrivacyItemKind::FormData => {
            vec![Message::new("privacy-note-page-only").with_arg("browser", browser_arg)]
        }
        PrivacyItemKind::RecentDocuments | PrivacyItemKind::JumpLists => Vec::new(),
    } // End of match kind.
} // End of fn browser_notes.

/// One Windows recent-list item.
fn windows_item(kind: PrivacyItemKind, id: &str) -> PrivacyItem {
    let notes: Vec<Message> = match kind {
        PrivacyItemKind::JumpLists => vec![Message::new("privacy-note-jump-lists-app")],
        PrivacyItemKind::Cookies
        | PrivacyItemKind::History
        | PrivacyItemKind::FormData
        | PrivacyItemKind::RecentDocuments => Vec::new(),
    }; // End of match kind.

    PrivacyItem {
        id: id.to_owned(),
        kind,
        profile: None,
        routes: vec![PrivacyRoute::OsMechanism],
        loss: loss_message(kind),
        notes,
    }
} // End of fn windows_item.

/// The id part of a kind (also its Fluent selector).
fn kind_id(kind: PrivacyItemKind) -> &'static str {
    match kind {
        PrivacyItemKind::Cookies => "cookies",
        PrivacyItemKind::History => "history",
        PrivacyItemKind::FormData => "form-data",
        PrivacyItemKind::RecentDocuments => "recent-documents",
        PrivacyItemKind::JumpLists => "jump-lists",
    } // End of match kind.
} // End of fn kind_id.

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(browser: Browser, name: &str) -> BrowserProfile {
        BrowserProfile {
            browser,
            dir: PathBuf::from(format!("X:\\profiles\\{name}")),
            name: name.to_owned(),
        }
    }

    #[test]
    fn only_cookies_offer_the_native_route_and_the_page_comes_first() {
        let items = privacy_items(&[profile(Browser::Chrome, "Default")]);

        for item in &items {
            let is_cookies = item.kind == PrivacyItemKind::Cookies;

            assert_eq!(
                item.offers(PrivacyRoute::NativeWholeFile),
                is_cookies,
                "{}",
                item.id
            );
        }
        let cookies = find_item(&items, "chrome.Default.cookies").unwrap();
        assert_eq!(
            cookies.routes.first(),
            Some(&PrivacyRoute::BrowserPage(Browser::Chrome))
        );
    }

    #[test]
    fn every_item_states_its_loss_and_recent_lists_use_the_os() {
        let items = privacy_items(&[profile(Browser::Firefox, "a.default")]);

        assert_eq!(items.len(), 5);
        for item in &items {
            assert!(item.loss.id().starts_with("privacy-loss-"), "{}", item.id);
        }
        let recent = find_item(&items, "windows.recent-documents").unwrap();
        assert_eq!(recent.routes, vec![PrivacyRoute::OsMechanism]);
    }

    #[test]
    fn firefox_history_names_places_and_unknown_ids_are_refused() {
        let items = privacy_items(&[profile(Browser::Firefox, "a.default")]);
        let history = find_item(&items, "firefox.a.default.history").unwrap();

        assert_eq!(history.notes[0].id(), "privacy-note-firefox-places");
        assert!(matches!(
            find_item(&items, "nope"),
            Err(PrivacyError::UnknownItem { .. })
        ));
    }

    #[test]
    fn overwrite_is_offered_on_hard_disks_only() {
        assert!(is_overwrite_offered(Some(DriveMedia::Hdd)));
        assert!(!is_overwrite_offered(Some(DriveMedia::Ssd)));
        assert!(!is_overwrite_offered(None));
    }
}
