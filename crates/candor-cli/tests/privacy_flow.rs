//! The Phase 5 `privacy` commands end to end on synthetic browser profiles in a sandbox, with
//! the real walker, identity and file services, and fakes for what would reach outside it
//! (known folders, the process list, the browser launcher, the Recycle Bin, OS commands).
//!
//! Covers: every item listed off with its loss first; `open` starts only the browser page;
//! the native plan holds whole cookie files only (never `places.sqlite`), is refused while the
//! browser runs, and `clean run` re-checks that before it changes anything.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::unwrap_used,
    reason = "fixture helpers outside #[test] functions stop the test on a setup failure"
)]

use std::path::PathBuf;
use std::time::SystemTime;

use candor_cli::CliError;
use candor_cli::care::{CareContext, CareSystem, Finish, run_care};
use candor_cli::care_args::{CareCommand, CareCommon, CleanRunArgs, ReportFormat};
use candor_cli::data_dir::DataDir;
use candor_cli::i18n::Localizer;
use candor_cli::privacy::{PrivacyAction, PrivacyArgs, run_privacy};
use candor_core::cleaning::{CleanupPlan, plan_hash};
use candor_os::{
    Browser, CancelToken, FileTime, ProcessAccess, ProcessInfo, ProcessKey, SystemTotals,
};
use candor_os_windows::content::WindowsContentReader;
use candor_os_windows::file_ops::WindowsFileOperations;
use candor_os_windows::free_space::WindowsFreeSpace;
use candor_os_windows::identity::WindowsFileIdentity;
use candor_os_windows::in_use::WindowsInUse;
use candor_os_windows::sync_root::WindowsSyncRoots;
use candor_os_windows::walker::WindowsVolumeSource;
use candor_testkit::Sandbox;
use candor_testkit::browser_profiles::{browser_folders, create_profile};
use candor_testkit::fakes::cleaning::{
    FakeElevation, FakeKnownFolders, FakeRecycleBin, FakeRunner,
};
use candor_testkit::fakes::resources::FakeResources;
use candor_testkit::fakes::{FakePrivacy, PrivacyCall, ProcessSpec};

/// The services of one run, over a sandbox with Chrome `Default` and Firefox `abc.default`.
struct Rig {
    sandbox: Sandbox,
    data: DataDir,
    folders: FakeKnownFolders,
    localizer: Localizer,
    launcher: FakePrivacy,
} // End of struct Rig.

impl Rig {
    fn new(name: &str) -> Self {
        let sandbox = Sandbox::new(name).unwrap();

        create_profile(&sandbox, Browser::Chrome, "Default").unwrap();
        create_profile(&sandbox, Browser::Firefox, "abc.default").unwrap();

        let data = DataDir::resolve(Some(&sandbox.path().join("data")), None).unwrap();
        let folders = browser_folders(&sandbox);

        Self {
            sandbox,
            data,
            folders,
            localizer: Localizer::en_us().unwrap(),
            launcher: FakePrivacy::new().with_browser(Browser::Chrome),
        }
    } // End of fn new.

    /// Runs `body` with a care system whose process list shows `running` images.
    fn with_system<T>(
        &self,
        running: &[&str],
        body: impl FnOnce(CareSystem<'_>, &mut CareContext<'_>) -> T,
    ) -> (T, String) {
        let volume = WindowsVolumeSource::new();
        let sync_roots = WindowsSyncRoots::new();
        let in_use = WindowsInUse::new();
        let mut processes = FakeResources::new(SystemTotals::default());

        processes.push_frame(running.iter().map(|image| process(image)).collect());

        let identity = WindowsFileIdentity::new();
        let free_space = WindowsFreeSpace::new();
        let file_ops = WindowsFileOperations::new();
        let recycle_bin = FakeRecycleBin::default();
        let content = WindowsContentReader::new();
        let runner = FakeRunner::default();
        let elevation = FakeElevation::default();
        let system = CareSystem {
            volume: &volume,
            folders: &self.folders,
            sync_roots: &sync_roots,
            in_use: &in_use,
            processes: &processes,
            identity: &identity,
            free_space: &free_space,
            file_ops: &file_ops,
            recycle_bin: &recycle_bin,
            content: &content,
            runner: &runner,
            elevation: &elevation,
            os_build: Some(26_100),
            quarantine_volume: Some(self.sandbox.path()),
        };
        let fixed_now: FileTime = FileTime::from_system_time(SystemTime::now()).unwrap();
        let now = move || fixed_now;
        let cancel = CancelToken::new();
        let mut out: Vec<u8> = Vec::new();
        let mut notices: Vec<u8> = Vec::new();
        let mut context = CareContext {
            localizer: &self.localizer,
            data: &self.data,
            cancel: &cancel,
            now: &now,
            out: &mut out,
            notices: &mut notices,
        };
        let result: T = body(system, &mut context);

        (result, String::from_utf8(out).unwrap())
    } // End of fn with_system.

    fn privacy(
        &self,
        action: PrivacyAction,
        running: &[&str],
    ) -> (Result<Finish, CliError>, String) {
        let args = PrivacyArgs {
            common: CareCommon::default(),
            action,
        };

        self.with_system(running, |system, context| {
            run_privacy(&args, system, &self.launcher, context)
        })
    } // End of fn privacy.

    fn saved_plan(&self) -> CleanupPlan {
        let entry = std::fs::read_dir(self.data.plans())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let json = std::fs::read_to_string(entry.path()).unwrap();

        serde_json::from_str(&json).unwrap()
    } // End of fn saved_plan.
} // End of impl Rig.

fn process(image: &str) -> ProcessSpec {
    ProcessSpec {
        info: ProcessInfo {
            key: ProcessKey {
                pid: 4242,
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
} // End of fn process.

fn plan_action(items: &[&str]) -> PrivacyAction {
    PrivacyAction::Plan {
        items: items.iter().map(|item| (*item).to_owned()).collect(),
        format: ReportFormat::Text,
    }
} // End of fn plan_action.

#[test]
fn list_shows_every_item_off_with_its_loss_first_and_changes_nothing() {
    let rig = Rig::new("p5-cli-privacy-list");
    let (result, text) = rig.privacy(PrivacyAction::List, &[]);
    let item_at: usize = text.find("chrome.Default.cookies").unwrap();
    let loss_at: usize = text[item_at..].find("Loses:").unwrap() + item_at;
    let routes_at: usize = text[item_at..].find("Ways to clear it").unwrap() + item_at;

    assert_eq!(result.unwrap(), Finish::Done);
    assert!(loss_at < routes_at, "{text}");
    assert!(text.contains("windows.recent-documents"), "{text}");
    assert!(!rig.data.root().exists(), "listing writes nothing");
    assert!(rig.launcher.calls().is_empty());
} // End of fn list_shows_every_item_off_with_its_loss_first_and_changes_nothing.

#[test]
fn open_starts_only_the_browser_page() {
    let rig = Rig::new("p5-cli-privacy-open");
    let action = PrivacyAction::Open {
        item: "chrome.Default.cookies".to_owned(),
    };
    let (result, _) = rig.privacy(action, &[]);

    assert_eq!(result.unwrap(), Finish::Done);
    assert_eq!(
        rig.launcher.calls(),
        vec![PrivacyCall::OpenPage(Browser::Chrome)]
    );
} // End of fn open_starts_only_the_browser_page.

#[test]
fn native_plan_lists_whole_cookie_files_only_and_never_places_sqlite() {
    let rig = Rig::new("p5-cli-privacy-plan");
    let items = ["chrome.Default.cookies", "firefox.abc.default.cookies"];
    let (result, text) = rig.privacy(plan_action(&items), &[]);
    let plan = rig.saved_plan();
    let paths: Vec<PathBuf> = plan.items.iter().map(|item| item.path.clone()).collect();

    assert_eq!(result.unwrap(), Finish::Done, "{text}");
    assert!(!paths.is_empty(), "{text}");
    assert!(
        paths.iter().all(|path| !path.ends_with("places.sqlite")),
        "{paths:?}"
    );
    assert!(
        paths.iter().all(|path| !path.ends_with("History")),
        "{paths:?}"
    );
    assert!(text.starts_with("You will be signed out"), "{text}");
} // End of fn native_plan_lists_whole_cookie_files_only_and_never_places_sqlite.

#[test]
fn native_plan_is_refused_while_the_browser_runs_and_run_rechecks() {
    let rig = Rig::new("p5-cli-privacy-running");
    let (refused, _) = rig.privacy(plan_action(&["chrome.Default.cookies"]), &["chrome.exe"]);

    assert!(matches!(refused, Err(CliError::Core(_))), "{refused:?}");
    assert!(!rig.data.plans().exists(), "a refused plan is not saved");

    let (planned, _) = rig.privacy(plan_action(&["chrome.Default.cookies"]), &[]);

    assert_eq!(planned.unwrap(), Finish::Done);

    let plan = rig.saved_plan();
    let hash = plan_hash(&plan).unwrap();
    let run = CareCommand::CleanRun(CleanRunArgs {
        common: CareCommon {
            data_dir: Some(rig.data.root().to_path_buf()),
        },
        plan_id: plan.id.0.clone(),
        confirm: hash.to_string(),
        items: None,
        dry_run: false,
        allow_admin: false,
        format: ReportFormat::Text,
    });
    let (rerun, _) = rig.with_system(&["chrome.exe"], |system, context| {
        run_care(&run, system, context)
    });
    let cookies_left: bool = plan.items.iter().all(|item| item.path.exists());

    assert!(matches!(rerun, Err(CliError::Core(_))), "{rerun:?}");
    assert!(cookies_left, "nothing moved while the browser ran");
} // End of fn native_plan_is_refused_while_the_browser_runs_and_run_rechecks.

#[test]
fn every_plan_format_and_the_saved_plan_state_the_loss_once() {
    let items: Vec<String> = vec!["chrome.Default.cookies".to_owned()];
    let json_rig = Rig::new("p5-cli-privacy-plan-json");
    let json_action = PrivacyAction::Plan {
        items: items.clone(),
        format: ReportFormat::Json,
    };
    let (json_result, json) = json_rig.privacy(json_action, &[]);
    let saved = json_rig.saved_plan();
    let html_rig = Rig::new("p5-cli-privacy-plan-html");
    let html_action = PrivacyAction::Plan {
        items,
        format: ReportFormat::Html,
    };
    let (html_result, html) = html_rig.privacy(html_action, &[]);
    let text_rig = Rig::new("p5-cli-privacy-plan-text-once");
    let (text_result, text) = text_rig.privacy(plan_action(&["chrome.Default.cookies"]), &[]);

    assert_eq!(json_result.unwrap(), Finish::Done, "{json}");
    assert_eq!(html_result.unwrap(), Finish::Done, "{html}");
    assert_eq!(text_result.unwrap(), Finish::Done, "{text}");
    assert!(json.contains("privacy-loss-cookies"), "{json}");
    assert!(
        saved
            .limitations
            .first()
            .is_some_and(|first| first.what().id() == "privacy-loss-cookies"),
        "{:?}",
        saved.limitations
    );
    assert!(html.contains("You will be signed out"), "{html}");
    assert_eq!(text.matches("You will be signed out").count(), 1, "{text}");
} // End of fn every_plan_format_and_the_saved_plan_state_the_loss_once.
