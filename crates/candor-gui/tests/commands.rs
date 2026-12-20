//! Command handlers against fakes (PLAN.md "Graphical interface options", tests: "Command
//! handlers against a fake core"): the plain functions behind `app_info`, `ui_text`,
//! `scan_start`, `tree_page`, `schedule_get` and `schedule_set`, with a `FakeVolume`, a
//! `FakeTaskStore` and the data folder inside a testkit `Sandbox` (nothing on the system
//! drive, no WebView, no Task Scheduler).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use candor_core::data_location::DataLocation;
use candor_core::schedule::{CLEAN_TASK_PATH, SCAN_TASK_PATH};
use candor_gui::commands::UNAVAILABLE_ID;
use candor_gui::commands::app::app_info_of;
use candor_gui::commands::schedule::{
    CONFIG_READ_ID, DAILY, ScheduleView, WEEKLY, WHEN_DAYS_ID, WHEN_KIND_ID, WHEN_TIME_ID,
    WhenView, apply_schedule, schedule_of,
};
use candor_gui::commands::session::ActionSession;
use candor_gui::commands::tree::{
    NO_SCAN_ID, RELATIVE_ROOT_ID, SortView, UNKNOWN_NODE_ID, page_of, start_scan,
};
use candor_gui::state::{GuiState, ScheduleServices};
use candor_gui::text::GuiText;
use candor_gui::{BUILT_IN_RULES, CLI_PROGRAM};
use candor_os::{
    CancelToken, OsError, OsErrorKind, OsOperation, OsTarget, OwnTaskSpec, TaskListing, TaskPath,
    TaskState, TaskStore,
};
use candor_rules::{RuleSet, load_rule_set};
use candor_testkit::Sandbox;
use candor_testkit::fakes::startup::FakeTaskStore;
use candor_testkit::fakes::volume::FakeVolume;

/// The root of the fake volume (absolute on Windows).
const ROOT: &str = r"S:\data";
/// A Safe rule of the built-in set.
const SAFE_RULE: &str = "win.user-temp";
/// A Review rule of the built-in set.
const REVIEW_RULE: &str = "win.crash-dumps";

/// A task store the test keeps a handle to.
struct SharedStore(Arc<FakeTaskStore>);

impl TaskStore for SharedStore {
    fn tasks(&self, cancel: &CancelToken) -> Result<TaskListing, OsError> {
        self.0.tasks(cancel)
    } // End of fn tasks.

    fn state(&self, path: &TaskPath) -> Result<TaskState, OsError> {
        self.0.state(path)
    } // End of fn state.

    fn set_state(&self, path: &TaskPath, state: TaskState) -> Result<(), OsError> {
        self.0.set_state(path, state)
    } // End of fn set_state.

    fn register_own(&self, spec: &OwnTaskSpec) -> Result<(), OsError> {
        self.0.register_own(spec)
    } // End of fn register_own.

    fn delete_own(&self, path: &TaskPath) -> Result<(), OsError> {
        self.0.delete_own(path)
    } // End of fn delete_own.
} // End of impl TaskStore for SharedStore.

/// A task store that refuses every registration (access denied).
struct RefusingStore;

impl TaskStore for RefusingStore {
    fn tasks(&self, _cancel: &CancelToken) -> Result<TaskListing, OsError> {
        Ok(TaskListing {
            tasks: Vec::new(),
            unreadable_folders: Vec::new(),
        })
    } // End of fn tasks.

    fn state(&self, _path: &TaskPath) -> Result<TaskState, OsError> {
        Err(denied(OsOperation::ListTasks))
    } // End of fn state.

    fn set_state(&self, _path: &TaskPath, _state: TaskState) -> Result<(), OsError> {
        Err(denied(OsOperation::ChangeTask))
    } // End of fn set_state.

    fn register_own(&self, _spec: &OwnTaskSpec) -> Result<(), OsError> {
        Err(denied(OsOperation::RegisterTask))
    } // End of fn register_own.

    fn delete_own(&self, _path: &TaskPath) -> Result<(), OsError> {
        Err(denied(OsOperation::RegisterTask))
    } // End of fn delete_own.
} // End of impl TaskStore for RefusingStore.

/// An access-denied error of `operation`.
fn denied(operation: OsOperation) -> OsError {
    OsError::new(operation, OsTarget::System, OsErrorKind::AccessDenied)
} // End of fn denied.

/// A fake volume with a folder of two files and two loose files.
fn volume() -> FakeVolume {
    let mut volume = FakeVolume::new(ROOT);

    volume
        .add_file(format!(r"{ROOT}\big\a.bin"), 7_000)
        .add_file(format!(r"{ROOT}\big\b.bin"), 3_000)
        .add_file(format!(r"{ROOT}\small.txt"), 100)
        .add_file(format!(r"{ROOT}\Middle.log"), 500);
    volume
} // End of fn volume.

/// The state over `volume` with its data folder in `sandbox`.
fn state_in(sandbox: &Sandbox, volume: FakeVolume) -> GuiState {
    let text = GuiText::en_us().unwrap();
    let data = DataLocation::Profile(sandbox.path().join("data"));

    GuiState::new(text, data, Box::new(volume), ActionSession::new())
} // End of fn state_in.

/// The built-in rule set.
fn rules() -> RuleSet {
    load_rule_set(BUILT_IN_RULES).unwrap()
} // End of fn rules.

/// The state with scheduling over `store`.
fn scheduled_state(sandbox: &Sandbox, store: Box<dyn TaskStore>) -> GuiState {
    let services = ScheduleServices {
        tasks: store,
        cli_program: PathBuf::from(r"S:\Candor").join(CLI_PROGRAM),
        rules: rules(),
    };

    state_in(sandbox, volume()).with_schedule(services)
} // End of fn scheduled_state.

/// A daily time.
fn daily(hour: u8, minute: u8) -> WhenView {
    WhenView {
        kind: DAILY.to_owned(),
        days: Vec::new(),
        hour,
        minute,
    }
} // End of fn daily.

/// A weekly time on `days`.
fn weekly(days: &[u8]) -> WhenView {
    WhenView {
        kind: WEEKLY.to_owned(),
        days: days.to_vec(),
        hour: 9,
        minute: 30,
    }
} // End of fn weekly.

/// A view with a daily report-only scan and cleaning off.
fn scan_only() -> ScheduleView {
    ScheduleView {
        scan: Some(daily(3, 15)),
        scan_profile: "weekly-check".to_owned(),
        clean_enabled: false,
        clean_rules: Vec::new(),
        clean: None,
    }
} // End of fn scan_only.

/// A view with cleaning enabled on `rules`.
fn cleaning(rules: &[&str]) -> ScheduleView {
    ScheduleView {
        clean_enabled: true,
        clean_rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
        clean: Some(weekly(&[0, 6])),
        ..scan_only()
    }
} // End of fn cleaning.

/// The own task registered at `path`, if any.
fn task_at(store: &FakeTaskStore, path: &str) -> Option<OwnTaskSpec> {
    store
        .own_tasks()
        .into_iter()
        .find(|spec| spec.path.0.to_string_lossy() == path)
} // End of fn task_at.

/// The text of `path`, or `None` when it does not exist.
fn file_text(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
} // End of fn file_text.

// ---------------------------------------------------------------- app

#[test]
fn app_info_reports_version_data_folder_and_installed_mode() {
    let sandbox = Sandbox::new("gui-app-info").unwrap();
    let state = state_in(&sandbox, volume());
    let info = app_info_of(&state).unwrap();

    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    assert!(info.data_dir.ends_with("data"));
    assert!(!info.portable, "a profile data folder is not portable");
} // End of fn app_info_reports_version_data_folder_and_installed_mode.

#[test]
fn app_info_lists_every_built_in_rule_with_a_rendered_title_and_its_risk() {
    let sandbox = Sandbox::new("gui-app-info-rules").unwrap();
    let state = state_in(&sandbox, volume());
    let info = app_info_of(&state).unwrap();
    let temp = info
        .rules
        .iter()
        .find(|rule| rule.id == "win.user-temp")
        .unwrap();
    let downloads = info
        .rules
        .iter()
        .find(|rule| rule.id == "downloads.old")
        .unwrap();

    assert!(info.rules.len() > 2, "{:?}", info.rules);
    assert_eq!(temp.risk, "safe");
    assert_eq!(downloads.risk, "review");
    assert!(
        info.rules
            .iter()
            .all(|rule| !rule.title.starts_with("rules-")),
        "every title is rendered, not a bare message id"
    );
} // End of fn app_info_lists_every_built_in_rule_with_a_rendered_title_and_its_risk.

#[test]
fn app_info_reports_portable_mode_only_with_a_portable_location() {
    let sandbox = Sandbox::new("gui-app-portable").unwrap();
    let text = GuiText::en_us().unwrap();
    let data = DataLocation::Portable(sandbox.path().join("data"));
    let state = GuiState::new(text, data, Box::new(volume()), ActionSession::new());

    assert!(app_info_of(&state).unwrap().portable);
} // End of fn app_info_reports_portable_mode_only_with_a_portable_location.

#[test]
fn ui_text_holds_gui_labels_and_no_message_with_arguments() {
    let text = GuiText::en_us().unwrap();
    let labels = text.ui_strings();

    assert!(labels.contains_key("gui-nav-schedule"));
    assert!(labels.contains_key("gui-schedule-clean-note"));
    assert!(
        labels.keys().all(|id| id.starts_with("gui-")),
        "only gui- ids"
    );
    assert!(
        !labels.contains_key("gui-error-unknown-node"),
        "needs an argument"
    );
    assert!(!labels.contains_key("schedule-error-rule-not-safe"));
} // End of fn ui_text_holds_gui_labels_and_no_message_with_arguments.

// ---------------------------------------------------------------- tree

#[test]
fn scan_keeps_the_tree_and_reports_roots_with_subtree_bytes() {
    let sandbox = Sandbox::new("gui-scan").unwrap();
    let state = state_in(&sandbox, volume());
    let view = start_scan(&state, ROOT).unwrap();

    assert_eq!(view.roots.len(), 1);
    assert_eq!(view.roots[0].bytes, 10_600);
    assert_eq!(view.files, 4);
    assert!(
        view.limitations
            .iter()
            .all(|line| !line.starts_with("storage-"))
    );
} // End of fn scan_keeps_the_tree_and_reports_roots_with_subtree_bytes.

#[test]
fn relative_root_is_refused_before_any_listing() {
    let sandbox = Sandbox::new("gui-scan-relative").unwrap();
    let state = state_in(&sandbox, volume());
    let error = start_scan(&state, r"data\sub").unwrap_err();
    let page_error = page_of(&state, 0, 0, 10, SortView::SizeDescending).unwrap_err();

    assert_eq!(error.message_id, RELATIVE_ROOT_ID);
    assert_ne!(error.text, RELATIVE_ROOT_ID, "rendered text");
    assert_eq!(page_error.message_id, NO_SCAN_ID, "no tree was stored");
} // End of fn relative_root_is_refused_before_any_listing.

#[test]
fn pages_list_children_largest_first_or_by_name() {
    let sandbox = Sandbox::new("gui-pages").unwrap();
    let state = state_in(&sandbox, volume());
    let root: u32 = start_scan(&state, ROOT).unwrap().roots[0].node;
    let by_size = page_of(&state, root, 0, 10, SortView::SizeDescending).unwrap();
    let by_name = page_of(&state, root, 0, 10, SortView::NameAscending).unwrap();
    let sizes: Vec<u64> = by_size.entries.iter().map(|entry| entry.bytes).collect();
    let names: Vec<&str> = by_name
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();

    assert_eq!(by_size.total_children, 3);
    assert_eq!(sizes, vec![10_000, 500, 100]);
    assert!(by_size.entries[0].has_children);
    assert!(!by_size.entries[1].has_children);
    assert_eq!(names, vec!["big", "Middle.log", "small.txt"]);
} // End of fn pages_list_children_largest_first_or_by_name.

#[test]
fn page_offset_and_limit_select_a_window() {
    let sandbox = Sandbox::new("gui-page-window").unwrap();
    let state = state_in(&sandbox, volume());
    let root: u32 = start_scan(&state, ROOT).unwrap().roots[0].node;
    let second = page_of(&state, root, 1, 1, SortView::SizeDescending).unwrap();
    let past_end = page_of(&state, root, 9, 5, SortView::SizeDescending).unwrap();

    assert_eq!(second.offset, 1);
    assert_eq!(second.entries.len(), 1);
    assert_eq!(second.entries[0].bytes, 500);
    assert!(past_end.entries.is_empty());
} // End of fn page_offset_and_limit_select_a_window.

#[test]
fn page_before_a_scan_is_refused() {
    let sandbox = Sandbox::new("gui-page-no-scan").unwrap();
    let state = state_in(&sandbox, volume());
    let error = page_of(&state, 0, 0, 10, SortView::SizeDescending).unwrap_err();

    assert_eq!(error.message_id, NO_SCAN_ID);
    assert_ne!(error.text, NO_SCAN_ID);
} // End of fn page_before_a_scan_is_refused.

#[test]
fn unknown_node_and_bad_limits_are_refused_with_rendered_messages() {
    let sandbox = Sandbox::new("gui-page-refused").unwrap();
    let state = state_in(&sandbox, volume());
    let root: u32 = start_scan(&state, ROOT).unwrap().roots[0].node;
    let unknown = page_of(&state, 9_999, 0, 10, SortView::SizeDescending).unwrap_err();
    let zero = page_of(&state, root, 0, 0, SortView::SizeDescending).unwrap_err();
    let above = page_of(&state, root, 0, 1_001, SortView::SizeDescending).unwrap_err();
    let largest = page_of(&state, root, 0, 1_000, SortView::SizeDescending);

    assert_eq!(unknown.message_id, UNKNOWN_NODE_ID);
    assert!(unknown.text.contains("9999") || unknown.text.contains("9,999"));
    assert_eq!(zero.message_id, "gui-error-page-limit");
    assert_eq!(above.message_id, "gui-error-page-limit");
    assert!(above.text.contains("1001") || above.text.contains("1,001"));
    assert!(largest.is_ok(), "the largest allowed page is served");
} // End of fn unknown_node_and_bad_limits_are_refused_with_rendered_messages.

#[test]
fn a_new_scan_replaces_the_tree_and_its_cached_orders() {
    let sandbox = Sandbox::new("gui-rescan").unwrap();
    let state = state_in(&sandbox, volume());
    let first_root: u32 = start_scan(&state, ROOT).unwrap().roots[0].node;

    page_of(&state, first_root, 0, 10, SortView::SizeDescending).unwrap();

    let rescanned = start_scan(&state, &format!(r"{ROOT}\big")).unwrap();
    let page = page_of(
        &state,
        rescanned.roots[0].node,
        0,
        10,
        SortView::SizeDescending,
    )
    .unwrap();
    let sizes: Vec<u64> = page.entries.iter().map(|entry| entry.bytes).collect();

    assert_eq!(rescanned.roots[0].bytes, 10_000);
    assert_eq!(sizes, vec![7_000, 3_000]);
} // End of fn a_new_scan_replaces_the_tree_and_its_cached_orders.

#[test]
fn unreadable_root_reports_the_core_message_not_display_text() {
    let sandbox = Sandbox::new("gui-scan-missing").unwrap();
    let state = state_in(&sandbox, volume());
    let result = start_scan(&state, r"S:\missing");

    match result {
        Ok(view) => assert!(view.limitations.iter().all(|line| !line.contains("Os {"))),
        Err(error) => {
            assert!(!error.message_id.is_empty());
            assert_ne!(error.text, error.message_id, "rendered");
        }
    } // End of match result.
} // End of fn unreadable_root_reports_the_core_message_not_display_text.

// ---------------------------------------------------------------- schedule

#[test]
fn schedule_defaults_to_no_scan_and_cleaning_off() {
    let sandbox = Sandbox::new("gui-schedule-default").unwrap();
    let state = state_in(&sandbox, volume());
    let view = schedule_of(&state).unwrap();

    assert_eq!(view.scan, None);
    assert!(!view.clean_enabled, "cleaning is off by default");
    assert!(view.clean_rules.is_empty());
    assert_eq!(view.clean, None);
} // End of fn schedule_defaults_to_no_scan_and_cleaning_off.

#[test]
fn scan_schedule_registers_a_report_only_task_and_saves_the_file() {
    let sandbox = Sandbox::new("gui-schedule-scan").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let saved = apply_schedule(&state, &scan_only()).unwrap();
    let task = task_at(&store, SCAN_TASK_PATH).unwrap();
    let arguments: String = task.arguments.to_string_lossy();

    assert_eq!(saved, scan_only());
    assert_eq!(
        schedule_of(&state).unwrap(),
        scan_only(),
        "read back from config.toml"
    );
    assert!(arguments.contains("--report-only"), "{arguments}");
    assert!(
        !arguments.contains("clean"),
        "a scheduled scan never cleans"
    );
    assert!(
        task_at(&store, CLEAN_TASK_PATH).is_none(),
        "cleaning off: no task"
    );
    assert!(task.program.ends_with(CLI_PROGRAM));
} // End of fn scan_schedule_registers_a_report_only_task_and_saves_the_file.

#[test]
fn removing_the_scan_schedule_removes_its_task() {
    let sandbox = Sandbox::new("gui-schedule-remove").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let mut nothing = scan_only();

    apply_schedule(&state, &scan_only()).unwrap();
    nothing.scan = None;
    apply_schedule(&state, &nothing).unwrap();

    assert!(store.own_tasks().is_empty(), "the scan task was removed");
    assert_eq!(schedule_of(&state).unwrap().scan, None);
} // End of fn removing_the_scan_schedule_removes_its_task.

#[test]
fn safe_cleaning_registers_a_plan_only_task() {
    let sandbox = Sandbox::new("gui-schedule-clean").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let saved = apply_schedule(&state, &cleaning(&[SAFE_RULE])).unwrap();
    let task = task_at(&store, CLEAN_TASK_PATH).unwrap();
    let arguments: String = task.arguments.to_string_lossy();

    assert_eq!(saved.clean_rules, vec![SAFE_RULE.to_owned()]);
    assert_eq!(saved.clean, Some(weekly(&[0, 6])));
    assert!(
        arguments.contains("--scheduled"),
        "prepares a plan: {arguments}"
    );
    assert!(arguments.contains(SAFE_RULE));
    assert!(!arguments.contains("--yes") && !arguments.contains("--confirm"));
} // End of fn safe_cleaning_registers_a_plan_only_task.

#[test]
fn review_or_unknown_rules_are_refused_and_change_nothing() {
    let sandbox = Sandbox::new("gui-schedule-refused").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let review = apply_schedule(&state, &cleaning(&[SAFE_RULE, REVIEW_RULE])).unwrap_err();
    let unknown = apply_schedule(&state, &cleaning(&["no.such-rule"])).unwrap_err();

    assert_eq!(review.message_id, "schedule-error-rule-not-safe");
    assert!(review.text.contains(REVIEW_RULE));
    assert_eq!(unknown.message_id, "schedule-error-unknown-rule");
    assert!(store.own_tasks().is_empty(), "no task registered");
    assert!(
        file_text(&state.config_path()).is_none(),
        "no settings written"
    );
} // End of fn review_or_unknown_rules_are_refused_and_change_nothing.

#[test]
fn review_rule_is_refused_even_while_cleaning_is_off() {
    let sandbox = Sandbox::new("gui-schedule-off-review").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let mut view = cleaning(&[REVIEW_RULE]);

    view.clean_enabled = false;

    let error = apply_schedule(&state, &view).unwrap_err();

    assert_eq!(error.message_id, "schedule-error-rule-not-safe");
    assert!(file_text(&state.config_path()).is_none());
} // End of fn review_rule_is_refused_even_while_cleaning_is_off.

#[test]
fn enabled_cleaning_without_rules_or_time_is_refused() {
    let sandbox = Sandbox::new("gui-schedule-incomplete").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let mut no_time = cleaning(&[SAFE_RULE]);

    no_time.clean = None;

    let without_rules = apply_schedule(&state, &cleaning(&[])).unwrap_err();
    let without_time = apply_schedule(&state, &no_time).unwrap_err();

    assert_eq!(
        without_rules.message_id,
        "schedule-error-clean-without-rules"
    );
    assert_eq!(
        without_time.message_id,
        "schedule-error-clean-without-schedule"
    );
    assert!(store.own_tasks().is_empty());
} // End of fn enabled_cleaning_without_rules_or_time_is_refused.

#[test]
fn bad_times_are_refused_and_good_ones_accepted() {
    let sandbox = Sandbox::new("gui-schedule-times").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let with = |when: WhenView| ScheduleView {
        scan: Some(when),
        ..scan_only()
    };
    let monthly = WhenView {
        kind: "monthly".to_owned(),
        ..daily(1, 0)
    };

    assert_eq!(
        apply_schedule(&state, &with(daily(24, 0)))
            .unwrap_err()
            .message_id,
        WHEN_TIME_ID
    );
    assert_eq!(
        apply_schedule(&state, &with(daily(0, 60)))
            .unwrap_err()
            .message_id,
        WHEN_TIME_ID
    );
    assert_eq!(
        apply_schedule(&state, &with(weekly(&[])))
            .unwrap_err()
            .message_id,
        WHEN_DAYS_ID
    );
    assert_eq!(
        apply_schedule(&state, &with(weekly(&[7])))
            .unwrap_err()
            .message_id,
        WHEN_DAYS_ID
    );
    assert_eq!(
        apply_schedule(&state, &with(monthly))
            .unwrap_err()
            .message_id,
        WHEN_KIND_ID
    );
    assert!(
        store.own_tasks().is_empty(),
        "nothing registered for a bad time"
    );

    let accepted = apply_schedule(&state, &with(weekly(&[1, 3, 5]))).unwrap();

    assert_eq!(accepted.scan, Some(weekly(&[1, 3, 5])));
    assert_eq!(
        apply_schedule(&state, &with(daily(23, 59))).unwrap().scan,
        Some(daily(23, 59))
    );
} // End of fn bad_times_are_refused_and_good_ones_accepted.

#[test]
fn invalid_profile_name_is_refused() {
    let sandbox = Sandbox::new("gui-schedule-profile").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let mut view = scan_only();

    view.scan_profile = "bad name; rm".to_owned();

    let error = apply_schedule(&state, &view).unwrap_err();

    assert_eq!(error.message_id, "schedule-error-invalid-profile");
    assert!(store.own_tasks().is_empty());
} // End of fn invalid_profile_name_is_refused.

#[test]
fn refused_task_change_leaves_the_settings_file_unchanged() {
    let sandbox = Sandbox::new("gui-schedule-task-refused").unwrap();
    let state = scheduled_state(&sandbox, Box::new(RefusingStore));
    let error = apply_schedule(&state, &scan_only()).unwrap_err();
    let staged_left: bool = state.config_path().with_extension("toml.new").exists();

    assert_eq!(error.message_id, "error-os");
    assert!(
        file_text(&state.config_path()).is_none(),
        "no settings written"
    );
    assert!(!staged_left, "the staged file was removed");
} // End of fn refused_task_change_leaves_the_settings_file_unchanged.

#[test]
fn schedule_set_without_scheduling_services_is_unavailable() {
    let sandbox = Sandbox::new("gui-schedule-unavailable").unwrap();
    let state = state_in(&sandbox, volume());
    let error = apply_schedule(&state, &scan_only()).unwrap_err();

    assert_eq!(error.message_id, UNAVAILABLE_ID);
    assert!(file_text(&state.config_path()).is_none());
} // End of fn schedule_set_without_scheduling_services_is_unavailable.

#[test]
fn invalid_settings_file_is_reported_and_left_unchanged() {
    let sandbox = Sandbox::new("gui-schedule-invalid-file").unwrap();
    let store = Arc::new(FakeTaskStore::new());
    let state = scheduled_state(&sandbox, Box::new(SharedStore(Arc::clone(&store))));
    let path: PathBuf = state.config_path();

    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "schema_version = 1\nsurprise = true\n").unwrap();

    let read = schedule_of(&state).unwrap_err();
    let saved = apply_schedule(&state, &scan_only()).unwrap_err();

    assert_eq!(read.message_id, "schedule-error-config-invalid");
    assert_eq!(saved.message_id, "schedule-error-config-invalid");
    assert_eq!(
        file_text(&path).unwrap(),
        "schema_version = 1\nsurprise = true\n"
    );
    assert!(store.own_tasks().is_empty(), "no task registered");
} // End of fn invalid_settings_file_is_reported_and_left_unchanged.

#[test]
fn unreadable_settings_path_is_reported_with_its_path() {
    let sandbox = Sandbox::new("gui-schedule-unreadable").unwrap();
    let state = state_in(&sandbox, volume());

    std::fs::create_dir_all(state.config_path()).unwrap();

    let error = schedule_of(&state).unwrap_err();

    assert_eq!(error.message_id, CONFIG_READ_ID);
    assert!(error.text.contains("config.toml"));
} // End of fn unreadable_settings_path_is_reported_with_its_path.
