//! The OS-mechanism route: the shell's recent-documents list and Jump Lists.
//!
//! `SHAddToRecentDocs` with a null item clears all usage data; Jump Lists are cleared per
//! application with `IApplicationDestinations::RemoveAllDestinations`, which keeps pinned
//! items. Both run through [`RecentListsCleaner`], after the user confirmed the item with its
//! loss stated first.

use candor_os::{RecentListsCleaner, WideText};

use super::{PrivacyError, PrivacyItem, PrivacyItemKind, PrivacyRoute};

/// The Application User Model ID whose Jump List the `windows.jump-lists` item clears (File
/// Explorer). Whether every Windows build uses this id is (unverified).
pub const EXPLORER_APP_ID: &str = "Microsoft.Windows.Explorer";

/// Clears the recent list behind `item` (`windows.recent-documents` or `windows.jump-lists`).
///
/// # Errors
///
/// [`PrivacyError::RouteNotOffered`] for an item without the OS-mechanism route, else the
/// cleaner's [`candor_os::OsError`].
pub fn clear_recent_item(
    item: &PrivacyItem,
    cleaner: &dyn RecentListsCleaner,
) -> Result<(), PrivacyError> {
    let is_offered = item.offers(PrivacyRoute::OsMechanism);

    if !is_offered {
        return Err(not_offered(item));
    } // End of if not is_offered.

    match item.kind {
        PrivacyItemKind::RecentDocuments => cleaner.clear_recent_documents()?,
        PrivacyItemKind::JumpLists => {
            let app_id = WideText::from_str_units(EXPLORER_APP_ID);

            cleaner.clear_jump_lists(&app_id)?;
        }
        PrivacyItemKind::Cookies | PrivacyItemKind::History | PrivacyItemKind::FormData => {
            return Err(not_offered(item));
        }
    } // End of match item.kind.

    Ok(())
} // End of fn clear_recent_item.

/// The "route not offered" error of `item`.
fn not_offered(item: &PrivacyItem) -> PrivacyError {
    PrivacyError::RouteNotOffered {
        id: item.id.clone(),
    }
} // End of fn not_offered.
