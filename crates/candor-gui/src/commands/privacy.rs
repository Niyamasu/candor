//! The Privacy page (part G, off by default): every item a separate choice with what will be
//! lost stated first; the browser's own clear-data page is the default route.
//!
//! The page's OS services live in [`PrivacyServices`], a second Tauri-managed state (the
//! composition root calls `.manage(PrivacyServices::windows())`); tests pass fakes. Items are
//! discovered again on every call, so an id always refers to what is on disk now. The native
//! route builds a plan through `candor_core::privacy::build_native_plan` (refused while the
//! browser runs) and hands it to [`crate::commands::plan::store_pending`], so it is confirmed
//! and executed through `plan_execute` like every other plan.

use std::collections::BTreeSet;
use std::time::SystemTime;

use candor_core::cleaning::{CleanupPlan, ExclusionList, PlanId, PlanInputs, ProtectedPaths};
use candor_core::privacy::{
    PrivacyError, PrivacyItem, build_native_plan, discover_profiles, find_item, item_label,
    native_plan_notes, native_rules, open_clear_data_page, privacy_items as items_of_profiles,
    privacy_rule_set, route_id,
};
use candor_os::{
    BrowserPageLauncher, CancelToken, FileTime, InUseProbe, KnownFolders, Message, ResourceProbe,
    SyncRootProbe, ToMessage,
};
use candor_rules::RuleSet;
use serde::Serialize;
use tauri::Manager;

use crate::commands::UNAVAILABLE_ID;
use crate::commands::plan::{PlanView, load_exclusions, store_pending};
use crate::commands::session::{message_error, run_blocking};
use crate::error::GuiError;
use crate::state::GuiState;
use crate::text::GuiText;

/// The OS services of the Privacy page.
pub struct PrivacyServices {
    /// Resolves `%LOCALAPPDATA%` and `%APPDATA%` (profile roots) and the protected folders.
    pub folders: Box<dyn KnownFolders>,
    /// Lists processes (the running-browser check).
    pub processes: Box<dyn ResourceProbe>,
    /// Opens a browser's clear-data page.
    pub launcher: Box<dyn BrowserPageLauncher>,
    /// Tells whether a folder is synced (rule 7).
    pub sync_roots: Box<dyn SyncRootProbe>,
    /// Tells whether a file is in use.
    pub in_use: Box<dyn InUseProbe>,
} // End of struct PrivacyServices.

impl std::fmt::Debug for PrivacyServices {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivacyServices")
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for PrivacyServices.

impl PrivacyServices {
    /// The Windows services (the composition root's choice).
    #[cfg(windows)]
    #[must_use]
    pub fn windows() -> Self {
        use candor_os_windows::in_use::WindowsInUse;
        use candor_os_windows::known_folders::WindowsKnownFolders;
        use candor_os_windows::privacy::WindowsBrowserPageLauncher;
        use candor_os_windows::resources::WindowsResourceProbe;
        use candor_os_windows::sync_root::WindowsSyncRoots;

        Self {
            folders: Box::new(WindowsKnownFolders::new()),
            processes: Box::new(WindowsResourceProbe::new()),
            launcher: Box::new(WindowsBrowserPageLauncher::new()),
            sync_roots: Box::new(WindowsSyncRoots::new()),
            in_use: Box::new(WindowsInUse::new()),
        }
    } // End of fn windows.
} // End of impl PrivacyServices.

/// One privacy item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyItemView {
    /// The stable item id.
    pub id: String,
    /// The rendered item name.
    pub label: String,
    /// The rendered loss statement, shown before anything else.
    pub loss: String,
    /// Rendered limits.
    pub notes: Vec<String>,
    /// The routes offered, default first: `browser-page`, `native-whole-file`, `os-mechanism`.
    pub routes: Vec<String>,
    /// Always `false`: nothing is pre-selected.
    pub selected: bool,
} // End of struct PrivacyItemView.

/// The privacy items found on this PC (profiles are walked on the blocking pool, so the
/// window never freezes).
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn privacy_items(app: tauri::AppHandle) -> Result<Vec<PrivacyItemView>, GuiError> {
    with_privacy(app, items_of).await
} // End of fn privacy_items.

/// Opens the browser's own clear-data page for an item (the default route).
///
/// # Errors
///
/// [`GuiError`] with the core's message (for example the browser is not installed).
#[tauri::command]
pub async fn privacy_open_page(app: tauri::AppHandle, item_id: String) -> Result<(), GuiError> {
    with_privacy(app, move |state, services| {
        open_page(state, services, &item_id)
    })
    .await
} // End of fn privacy_open_page.

/// Builds a confirmed-plan candidate for the native route of the chosen items (refused while the
/// browser runs); executed through `plan_execute`.
///
/// # Errors
///
/// [`GuiError`] with the core's message.
#[tauri::command]
pub async fn privacy_plan(
    app: tauri::AppHandle,
    item_ids: Vec<String>,
) -> Result<PlanView, GuiError> {
    with_privacy(app, move |state, services| {
        plan_privacy(state, services, &item_ids)
    })
    .await
} // End of fn privacy_plan.

/// Runs `job` on the blocking pool with the managed [`GuiState`] and [`PrivacyServices`].
async fn with_privacy<T, F>(app: tauri::AppHandle, job: F) -> Result<T, GuiError>
where
    T: Send + 'static,
    F: FnOnce(&GuiState, &PrivacyServices) -> Result<T, GuiError> + Send + 'static,
{
    let services_app: tauri::AppHandle = app.clone();

    run_blocking(app, move |state| {
        match services_app.try_state::<PrivacyServices>() {
            Some(services) => job(state, &services),
            None => Err(message_error(&state.text, UNAVAILABLE_ID)),
        } // End of match try_state.
    })
    .await
} // End of fn with_privacy.

/// The items, none selected, each with its loss.
///
/// # Errors
///
/// [`GuiError`] with the core's message.
pub fn items_of(
    state: &GuiState,
    services: &PrivacyServices,
) -> Result<Vec<PrivacyItemView>, GuiError> {
    let items: Vec<PrivacyItem> = current_items(state, services)?;
    let views: Vec<PrivacyItemView> = items
        .iter()
        .map(|item| item_view(&state.text, item))
        .collect();

    Ok(views)
} // End of fn items_of.

/// Opens the clear-data page of the item `item_id`.
///
/// # Errors
///
/// [`GuiError`] with the core's message (unknown item, no page route, browser not installed).
pub fn open_page(
    state: &GuiState,
    services: &PrivacyServices,
    item_id: &str,
) -> Result<(), GuiError> {
    let items: Vec<PrivacyItem> = current_items(state, services)?;
    let item: &PrivacyItem =
        find_item(&items, item_id).map_err(|error| gui_error(state, &error))?;

    open_clear_data_page(item, services.launcher.as_ref()).map_err(|error| gui_error(state, &error))
} // End of fn open_page.

/// Builds the native plan of the chosen cookie items and stores it as pending.
///
/// # Errors
///
/// [`GuiError`] with the core's message (unknown item, route not offered, browser running,
/// plan refused).
pub fn plan_privacy(
    state: &GuiState,
    services: &PrivacyServices,
    item_ids: &[String],
) -> Result<PlanView, GuiError> {
    let items: Vec<PrivacyItem> = current_items(state, services)?;
    let chosen: Vec<PrivacyItem> =
        chosen_items(&items, item_ids).map_err(|error| gui_error(state, &error))?;
    let plan: CleanupPlan = native_plan(state, services, &chosen)?;
    let notes: Vec<String> = render_all(&state.text, &native_plan_notes(&chosen));

    store_pending(state, plan, notes)
} // End of fn plan_privacy.

/// The items discovered now.
fn current_items(
    state: &GuiState,
    services: &PrivacyServices,
) -> Result<Vec<PrivacyItem>, GuiError> {
    let cancel = CancelToken::new();
    let profiles = discover_profiles(state.volume.as_ref(), services.folders.as_ref(), &cancel)
        .map_err(|error| gui_error(state, &error))?;

    Ok(items_of_profiles(&profiles))
} // End of fn current_items.

/// The chosen items, each id once, in the order first given.
fn chosen_items(
    items: &[PrivacyItem],
    item_ids: &[String],
) -> Result<Vec<PrivacyItem>, PrivacyError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut chosen: Vec<PrivacyItem> = Vec::with_capacity(item_ids.len());

    for id in item_ids {
        let is_new = seen.insert(id.as_str());

        if is_new {
            chosen.push(find_item(items, id)?.clone());
        } // End of if is_new.
    } // End of for id.

    Ok(chosen)
} // End of fn chosen_items.

/// Builds the native plan of `chosen` with the page's services.
fn native_plan(
    state: &GuiState,
    services: &PrivacyServices,
    chosen: &[PrivacyItem],
) -> Result<CleanupPlan, GuiError> {
    let to_error = |error: PrivacyError| gui_error(state, &error);
    let privacy_rules: RuleSet = privacy_rule_set().map_err(to_error)?;
    let rules: RuleSet = native_rules(chosen, &privacy_rules).map_err(to_error)?;
    let exclusions: ExclusionList = load_exclusions(state)?;
    let protected: ProtectedPaths = ProtectedPaths::from_known_folders(services.folders.as_ref())
        .map_err(|error| gui_error(state, &error))?;
    let now: FileTime = now_or_error(state)?;
    let cancel = CancelToken::new();
    let inputs = PlanInputs {
        volume: state.volume.as_ref(),
        folders: services.folders.as_ref(),
        sync_roots: services.sync_roots.as_ref(),
        in_use: services.in_use.as_ref(),
        processes: services.processes.as_ref(),
        rules: &rules,
        exclusions: &exclusions,
        protected: &protected,
        quarantine_root: None,
        os_build: None,
        now,
        id: PlanId(format!("privacy.{}", now.0)),
        cancel: &cancel,
    };

    build_native_plan(&inputs, chosen).map_err(to_error)
} // End of fn native_plan.

/// Now as a [`FileTime`].
fn now_or_error(state: &GuiState) -> Result<FileTime, GuiError> {
    FileTime::from_system_time(SystemTime::now())
        .ok_or_else(|| GuiError::from_message(&state.text, &Message::new("privacy-error-clock")))
} // End of fn now_or_error.

/// The view of one item.
fn item_view(text: &GuiText, item: &PrivacyItem) -> PrivacyItemView {
    let routes: Vec<String> = item
        .routes
        .iter()
        .map(|route| route_id(*route).to_owned())
        .collect();

    PrivacyItemView {
        id: item.id.clone(),
        label: text.render_or_id(&item_label(item)),
        loss: text.render_or_id(&item.loss),
        notes: render_all(text, &item.notes),
        routes,
        selected: false,
    }
} // End of fn item_view.

/// Every message rendered, in order.
fn render_all(text: &GuiText, messages: &[Message]) -> Vec<String> {
    messages
        .iter()
        .map(|message| text.render_or_id(message))
        .collect()
} // End of fn render_all.

/// The rendered error of `error`.
fn gui_error(state: &GuiState, error: &dyn ToMessage) -> GuiError {
    GuiError::new(&state.text, error)
} // End of fn gui_error.

#[cfg(test)]
#[cfg(windows)]
mod tests {
    use std::sync::Arc;

    use candor_core::data_location::DataLocation;
    use candor_os::{
        Browser, FileTime, OsError, ProcessAccess, ProcessInfo, ProcessKey, SystemTotals,
    };
    use candor_os_windows::walker::{LinkCountMode, WindowsVolumeSource};
    use candor_testkit::Sandbox;
    use candor_testkit::browser_profiles::{browser_folders, create_profile};
    use candor_testkit::fakes::{
        FakeInUse, FakePrivacy, FakeResources, FakeSyncRoots, PrivacyCall, ProcessSpec,
    };

    use super::*;
    use crate::commands::session::ActionSession;
    use crate::state::lock;

    /// Lends one shared fake to the services, so the test can read its calls.
    struct SharedLauncher(Arc<FakePrivacy>);

    impl BrowserPageLauncher for SharedLauncher {
        fn open_clear_data_page(&self, browser: Browser) -> Result<(), OsError> {
            self.0.open_clear_data_page(browser)
        }
    }

    fn process(image: &str) -> ProcessSpec {
        ProcessSpec {
            info: ProcessInfo {
                key: ProcessKey {
                    pid: 7,
                    start_time: FileTime(1),
                },
                parent_pid: None,
                image_name: image.to_owned(),
                image_path: None,
                package_id: None,
                session_id: Some(1),
                access: ProcessAccess::Limited,
            },
            memory: None,
            cpu: None,
            io: None,
            issue: None,
        }
    }

    fn fixture(
        name: &str,
        running: &[&str],
    ) -> (Sandbox, GuiState, PrivacyServices, Arc<FakePrivacy>) {
        let sandbox = Sandbox::new(name).unwrap();
        create_profile(&sandbox, Browser::Chrome, "Default").unwrap();
        create_profile(&sandbox, Browser::Firefox, "abc.default").unwrap();
        let data = sandbox.tree().dir("data").unwrap();
        let volume = WindowsVolumeSource::new().with_link_counts(LinkCountMode::OpenEachFile);
        let state = GuiState::new(
            GuiText::en_us().unwrap(),
            DataLocation::Portable(data),
            Box::new(volume),
            ActionSession::default(),
        );
        let mut probe = FakeResources::new(SystemTotals::default());
        probe.push_frame(running.iter().map(|image| process(image)).collect());
        let fake = Arc::new(FakePrivacy::new().with_browser(Browser::Chrome));
        let services = PrivacyServices {
            folders: Box::new(browser_folders(&sandbox)),
            processes: Box::new(probe),
            launcher: Box::new(SharedLauncher(Arc::clone(&fake))),
            sync_roots: Box::new(FakeSyncRoots::default()),
            in_use: Box::new(FakeInUse::default()),
        };

        (sandbox, state, services, fake)
    }

    #[test]
    fn items_are_unselected_and_state_their_loss_as_text() {
        let (_sandbox, state, services, _fake) = fixture("p5privacy-gui-items", &[]);
        let views = items_of(&state, &services).unwrap();

        assert_eq!(views.len(), 2 * 3 + 2);
        for view in &views {
            assert!(!view.selected, "{}", view.id);
            assert!(
                !view.loss.starts_with("privacy-"),
                "rendered: {}",
                view.loss
            );
            assert!(
                !view.label.starts_with("privacy-"),
                "rendered: {}",
                view.label
            );
            assert!(!view.routes.is_empty(), "{}", view.id);
        }
        let cookies = views
            .iter()
            .find(|view| view.id == "chrome.Default.cookies")
            .unwrap();
        assert_eq!(cookies.routes, vec!["browser-page", "native-whole-file"]);
    }

    #[test]
    fn running_browser_refuses_the_plan_with_its_message() {
        let (_sandbox, state, services, _fake) = fixture("p5privacy-gui-running", &["chrome.exe"]);
        let ids = vec!["chrome.Default.cookies".to_owned()];

        let refused = plan_privacy(&state, &services, &ids).unwrap_err();

        assert_eq!(refused.message_id, "privacy-error-browser-running");
        assert!(lock(&state.actions).pending.is_empty(), "nothing stored");
    }

    #[test]
    fn closed_browser_stores_an_unselected_plan_with_the_loss_first() {
        let (_sandbox, state, services, _fake) = fixture("p5privacy-gui-closed", &["explorer.exe"]);
        let ids = vec!["firefox.abc.default.cookies".to_owned()];

        let view = plan_privacy(&state, &services, &ids).unwrap();
        let loss: String = state
            .text
            .render_or_id(&Message::new("privacy-loss-cookies"));

        assert_eq!(view.items.len(), 3, "cookies.sqlite with -wal and -shm");
        assert!(view.items.iter().all(|item| !item.selected));
        assert_eq!(view.notes.first(), Some(&loss));
        assert!(lock(&state.actions).pending.contains_key(&view.plan_id));
    }

    #[test]
    fn page_route_only_for_browser_items_and_known_ids() {
        let (_sandbox, state, services, fake) = fixture("p5privacy-gui-page", &[]);

        open_page(&state, &services, "chrome.Default.history").unwrap();
        let recent = open_page(&state, &services, "windows.recent-documents").unwrap_err();
        let unknown = open_page(&state, &services, "chrome.Nope.cookies").unwrap_err();
        let history_plan = plan_privacy(&state, &services, &["chrome.Default.history".to_owned()]);

        assert_eq!(recent.message_id, "privacy-error-route-not-offered");
        assert_eq!(unknown.message_id, "privacy-error-unknown-item");
        assert_eq!(
            history_plan.unwrap_err().message_id,
            "privacy-error-route-not-offered"
        );
        assert_eq!(fake.calls(), vec![PrivacyCall::OpenPage(Browser::Chrome)]);
    }
}
