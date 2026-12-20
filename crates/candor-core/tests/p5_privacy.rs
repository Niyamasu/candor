//! Part G on synthetic browser profiles inside a `Sandbox` under `CANDOR_TEST_ROOT`: profile
//! discovery, every item off with its loss first, the running-browser block (fake process
//! list) and its re-check before execution, the native cookie plan, `places.sqlite`, `History`,
//! `Web Data` and `formhistory.sqlite` never matched by any rule file in `/rules`, overwrite
//! only on hard disks, and the page and recent-list routes through `FakePrivacy`. No real
//! browser starts, no real recent list is cleared and no real profile is read.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::expect_used,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use candor_core::cleaning::exclusions::{EXCLUSIONS_SCHEMA_VERSION, ExclusionFile, PathExclusion};
use candor_core::cleaning::{
    CleanupPlan, ExclusionList, ExclusionScope, PlanAction, PlanId, PlanInputs, ProtectedPaths,
    build_plan,
};
use candor_core::privacy::{
    BrowserProfile, OverwriteGuards, PrivacyError, PrivacyItem, PrivacyItemKind, PrivacyRoute,
    build_native_plan, clear_recent_item, discover_profiles, find_item, is_never_whole_file,
    native_rules, open_clear_data_page, overwrite_file, privacy_items, privacy_rule_set,
    recheck_before_execution,
};
use candor_os::{
    Browser, CancelToken, DriveMedia, FileTime, KnownFolder, KnownFolders, OsErrorKind,
    ProcessAccess, ProcessInfo, ProcessKey, SystemTotals, WideText,
};
use candor_os_windows::walker::{LinkCountMode, WindowsVolumeSource};
use candor_rules::{RiskLevel, RuleSet, load_rule_set};
use candor_testkit::browser_profiles::{browser_folders, create_profile, profiles_relative_root};
use candor_testkit::fakes::{
    FakeInUse, FakeKnownFolders, FakePrivacy, FakeResources, FakeSyncRoots, PrivacyCall,
    ProcessSpec, ResourceCall,
};
use candor_testkit::windows_fixtures::create_junction;
use candor_testkit::{Sandbox, TreeBuilder};

/// A sandbox holding Chrome `Default` and `Profile 1`, Edge `Default`, Firefox `abc.default`,
/// a Chromium non-profile folder and a profile folder that is a junction.
struct Profiles {
    sandbox: Sandbox,
    folders: FakeKnownFolders,
} // End of struct Profiles.

fn profiles(name: &str) -> Profiles {
    let sandbox = Sandbox::new(name).expect("sandbox under CANDOR_TEST_ROOT");

    for (browser, profile) in [
        (Browser::Chrome, "Default"),
        (Browser::Chrome, "Profile 1"),
        (Browser::Edge, "Default"),
        (Browser::Firefox, "abc.default"),
    ] {
        create_profile(&sandbox, browser, profile).expect("synthetic profile");
    }

    let chrome_root: PathBuf = profiles_relative_root(Browser::Chrome);
    let tree: TreeBuilder<'_> = sandbox.tree();

    tree.file(chrome_root.join("ShaderCache").join("data_0"), 64)
        .expect("non-profile folder");
    tree.file(Path::new("Elsewhere").join("Network").join("Cookies"), 64)
        .expect("junction target");
    create_junction(
        &sandbox,
        sandbox.path().join(&chrome_root).join("Profile 9"),
        sandbox.path().join("Elsewhere"),
    )
    .expect("junction profile");

    let folders = browser_folders(&sandbox);

    Profiles { sandbox, folders }
}

fn volume() -> WindowsVolumeSource {
    WindowsVolumeSource::new().with_link_counts(LinkCountMode::OpenEachFile)
}

fn discovered(fixture: &Profiles) -> Vec<BrowserProfile> {
    discover_profiles(&volume(), &fixture.folders, &CancelToken::new()).expect("discovery")
}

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
}

fn processes(frames: Vec<Vec<ProcessSpec>>) -> FakeResources {
    let mut fake = FakeResources::new(SystemTotals::default());

    for frame in frames {
        fake.push_frame(frame);
    }
    fake
}

fn now() -> FileTime {
    FileTime::from_system_time(SystemTime::now()).expect("now converts")
}

/// Builds a plan of `rules` over the fixture with `probe`; `chosen` picks the privacy builder
/// for those items instead of the plain builder.
fn plan_with(
    fixture: &Profiles,
    rules: &RuleSet,
    probe: &FakeResources,
    chosen: Option<&[PrivacyItem]>,
) -> Result<CleanupPlan, PrivacyError> {
    let volume = volume();
    let protected = ProtectedPaths::from_known_folders(&fixture.folders).expect("policy");
    let quarantine_root: PathBuf = fixture.sandbox.path().join("CandorQuarantine");
    let cancel = CancelToken::new();
    let inputs = PlanInputs {
        volume: &volume,
        folders: &fixture.folders,
        sync_roots: &FakeSyncRoots::default(),
        in_use: &FakeInUse::default(),
        processes: probe,
        rules,
        exclusions: &ExclusionList::default(),
        protected: &protected,
        quarantine_root: Some(&quarantine_root),
        os_build: None,
        now: now(),
        id: PlanId("p5privacy".to_owned()),
        cancel: &cancel,
    };

    match chosen {
        Some(items) => build_native_plan(&inputs, items),
        None => Ok(build_plan(&inputs)?),
    }
}

fn chosen(items: &[PrivacyItem], ids: &[&str]) -> Vec<PrivacyItem> {
    ids.iter()
        .map(|id| find_item(items, id).expect("item exists").clone())
        .collect()
}

fn file_names(plan: &CleanupPlan) -> BTreeSet<String> {
    plan.items
        .iter()
        .filter_map(|item| item.path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn p5_privacy_discovers_plain_profiles_only() {
    let fixture = profiles("p5privacy-discover");
    let found: Vec<(Browser, String)> = discovered(&fixture)
        .into_iter()
        .map(|profile| (profile.browser, profile.name))
        .collect();

    assert_eq!(
        found,
        vec![
            (Browser::Chrome, "Default".to_owned()),
            (Browser::Chrome, "Profile 1".to_owned()),
            (Browser::Edge, "Default".to_owned()),
            (Browser::Firefox, "abc.default".to_owned()),
        ]
    );
}

#[test]
fn p5_privacy_missing_browser_folders_mean_no_profiles() {
    let sandbox = Sandbox::new("p5privacy-empty").expect("sandbox");
    let folders = browser_folders(&sandbox);
    let found = discover_profiles(&volume(), &folders, &CancelToken::new()).expect("discovery");

    assert!(found.is_empty());
    assert_eq!(
        privacy_items(&found).len(),
        2,
        "only the Windows recent lists"
    );
}

#[test]
fn p5_privacy_every_item_is_a_separate_choice_with_its_loss_first() {
    let fixture = profiles("p5privacy-items");
    let items = privacy_items(&discovered(&fixture));
    let ids: BTreeSet<&str> = items.iter().map(|item| item.id.as_str()).collect();

    assert_eq!(ids.len(), items.len(), "ids are unique");
    assert_eq!(items.len(), 4 * 3 + 2);
    for item in &items {
        assert!(item.loss.id().starts_with("privacy-loss-"), "{}", item.id);
        let native = item.offers(PrivacyRoute::NativeWholeFile);
        assert_eq!(native, item.kind == PrivacyItemKind::Cookies, "{}", item.id);
    }
}

#[test]
fn p5_privacy_running_browser_blocks_the_native_route() {
    let fixture = profiles("p5privacy-running");
    let items = privacy_items(&discovered(&fixture));
    let picked = chosen(&items, &["chrome.Default.cookies"]);
    let rules = native_rules(&picked, &privacy_rule_set().expect("rules")).expect("narrowed");
    let running = processes(vec![vec![process("CHROME.EXE"), process("explorer.exe")]]);

    let refused = plan_with(&fixture, &rules, &running, Some(&picked));

    assert!(matches!(
        refused,
        Err(PrivacyError::BrowserRunning {
            browser: Browser::Chrome
        })
    ));
}

#[test]
fn p5_privacy_unknown_process_state_blocks_too() {
    let fixture = profiles("p5privacy-unknown");
    let items = privacy_items(&discovered(&fixture));
    let picked = chosen(&items, &["firefox.abc.default.cookies"]);
    let rules = native_rules(&picked, &privacy_rule_set().expect("rules")).expect("narrowed");
    let mut failing = processes(Vec::new());
    failing.fail(ResourceCall::Processes, OsErrorKind::AccessDenied);

    let refused = plan_with(&fixture, &rules, &failing, Some(&picked));

    assert!(matches!(refused, Err(PrivacyError::Os(_))));
}

#[test]
fn p5_privacy_closed_browser_allows_a_review_quarantine_plan_of_the_chosen_profile() {
    let fixture = profiles("p5privacy-closed");
    let items = privacy_items(&discovered(&fixture));
    let picked = chosen(
        &items,
        &["chrome.Default.cookies", "firefox.abc.default.cookies"],
    );
    let rules = native_rules(&picked, &privacy_rule_set().expect("rules")).expect("narrowed");
    let closed = processes(vec![vec![process("msedge.exe")]]);

    let plan = plan_with(&fixture, &rules, &closed, Some(&picked)).expect("plan");
    let default_dir: PathBuf = fixture
        .sandbox
        .path()
        .join(profiles_relative_root(Browser::Chrome))
        .join("Default");

    assert_eq!(
        file_names(&plan),
        BTreeSet::from(
            [
                "Cookies",
                "Cookies-journal",
                "cookies.sqlite",
                "cookies.sqlite-wal",
                "cookies.sqlite-shm"
            ]
            .map(str::to_owned)
        )
    );
    assert_eq!(
        plan.items.len(),
        5,
        "Profile 1 and the junction profile are not planned"
    );
    for item in &plan.items {
        assert_eq!(item.risk, RiskLevel::Review);
        assert_eq!(item.action, PlanAction::Quarantine);
        assert!(!item.preselected, "{:?}", item.path);
    }
    assert!(
        plan.items
            .iter()
            .any(|item| item.path.starts_with(&default_dir))
    );
}

#[test]
fn p5_privacy_browser_is_checked_again_right_before_execution() {
    let fixture = profiles("p5privacy-recheck");
    let items = privacy_items(&discovered(&fixture));
    let picked = chosen(&items, &["edge.Default.cookies"]);
    let rules = native_rules(&picked, &privacy_rule_set().expect("rules")).expect("narrowed");
    // One listing for the privacy check, one for the builder's precondition, then Edge starts.
    let probe = processes(vec![Vec::new(), Vec::new(), vec![process("msedge.exe")]]);
    let cancel = CancelToken::new();

    let plan = plan_with(&fixture, &rules, &probe, Some(&picked)).expect("closed at plan time");
    let recheck = recheck_before_execution(&plan, &probe, &cancel);

    assert_eq!(plan.items.len(), 2, "Cookies and Cookies-journal");

    assert!(matches!(
        recheck,
        Err(PrivacyError::BrowserRunning {
            browser: Browser::Edge
        })
    ));
}

#[test]
fn p5_privacy_recheck_ignores_plans_without_privacy_lines() {
    let fixture = profiles("p5privacy-other-plan");
    let cache_file: PathBuf = profiles_relative_root(Browser::Chrome)
        .join("Default")
        .join("Cache")
        .join("Cache_Data")
        .join("data_1");
    fixture
        .sandbox
        .tree()
        .file(cache_file, 512)
        .expect("cache file");
    let rules = load_rule_set(
        &std::fs::read_to_string(workspace().join("rules").join("windows-core.toml"))
            .expect("core rules"),
    )
    .expect("core rules load");
    let closed = processes(vec![Vec::new()]);
    let plan = plan_with(&fixture, &rules, &closed, None).expect("plan");
    let running = processes(vec![vec![process("chrome.exe")]]);

    assert!(
        plan.items
            .iter()
            .any(|item| item.rule.rule_id == "browser.chrome.cache"),
        "a non-privacy line"
    );
    assert!(recheck_before_execution(&plan, &running, &CancelToken::new()).is_ok());
}

/// The workspace root.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

/// Every rule file in `/rules`.
fn every_rule_file() -> Vec<(PathBuf, RuleSet)> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(workspace().join("rules"))
        .expect("rules folder")
        .map(|entry| entry.expect("rules entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();

    files
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("rule file reads");
            let set = load_rule_set(&text)
                .map_err(|error| format!("{path:?}: {error:?}"))
                .expect("every rule file loads");
            (path, set)
        })
        .collect()
}

#[test]
fn p5_privacy_history_and_form_data_never_match_any_rule_file() {
    let fixture = profiles("p5privacy-never");
    let closed = processes(Vec::new());
    let sets = every_rule_file();

    assert!(sets.len() >= 2, "windows-core.toml and privacy.toml");
    for (path, set) in &sets {
        let plan = plan_with(&fixture, set, &closed, None).expect("plan");
        let named = plan
            .items
            .iter()
            .map(|item| item.path.as_path())
            .chain(plan.skipped.iter().map(|skip| skip.path.as_path()));

        for candidate in named {
            let name = candidate.file_name().expect("file name");

            assert!(!is_never_whole_file(name), "{path:?} matched {candidate:?}");
        }
    }
}

#[test]
fn p5_privacy_native_route_of_every_profile_never_names_history_or_form_data() {
    let fixture = profiles("p5privacy-native-all");
    let items = privacy_items(&discovered(&fixture));
    let all_cookies: Vec<PrivacyItem> = items
        .iter()
        .filter(|item| item.kind == PrivacyItemKind::Cookies)
        .cloned()
        .collect();
    let rules = native_rules(&all_cookies, &privacy_rule_set().expect("rules")).expect("narrow");
    let plan =
        plan_with(&fixture, &rules, &processes(Vec::new()), Some(&all_cookies)).expect("plan");

    assert_eq!(
        plan.items.len(),
        3 * 2 + 3,
        "3 Chromium profiles x 2, Firefox x 3"
    );
    for name in file_names(&plan) {
        assert!(!is_never_whole_file(std::ffi::OsStr::new(&name)), "{name}");
    }
}

#[test]
fn p5_privacy_history_items_have_no_native_route() {
    let fixture = profiles("p5privacy-history");
    let items = privacy_items(&discovered(&fixture));
    let picked = chosen(&items, &["firefox.abc.default.history"]);

    let refused = native_rules(&picked, &privacy_rule_set().expect("rules"));

    assert!(matches!(refused, Err(PrivacyError::RouteNotOffered { .. })));
}

fn guards_fixture(name: &str) -> (Sandbox, FakeKnownFolders, PathBuf) {
    let sandbox = Sandbox::new(name).expect("sandbox");
    let folders = browser_folders(&sandbox);
    let file: PathBuf = sandbox.tree().file("wipe.bin", 100).expect("file");

    (sandbox, folders, file)
}

#[test]
fn p5_privacy_overwrite_is_refused_on_ssd_and_unknown_media() {
    let (_sandbox, folders, file) = guards_fixture("p5privacy-overwrite-ssd");
    let protected = ProtectedPaths::from_known_folders(&folders).expect("policy");
    let exclusions = ExclusionList::default();
    let guards = OverwriteGuards {
        protected: &protected,
        exclusions: &exclusions,
    };
    let fake = FakePrivacy::new().with_file(file.clone(), 100);
    let cancel = CancelToken::new();

    for media in [Some(DriveMedia::Ssd), None] {
        let refused = overwrite_file(&fake, guards, media, &file, &cancel);

        assert!(matches!(refused, Err(PrivacyError::OverwriteNotOffered)));
    }
    assert!(fake.calls().is_empty(), "nothing reached the overwriter");
}

#[test]
fn p5_privacy_overwrite_runs_on_hdd_but_never_on_protected_or_excluded_paths() {
    let (_sandbox, folders, file) = guards_fixture("p5privacy-overwrite-hdd");
    let protected = ProtectedPaths::from_known_folders(&folders).expect("policy");
    let windows_file: PathBuf = folders
        .path(KnownFolder::Windows)
        .expect("windows folder")
        .join("System32")
        .join("x.dll");
    let exclusions_none = ExclusionList::default();
    let fake = FakePrivacy::new().with_file(file.clone(), 100);
    let cancel = CancelToken::new();
    let hdd = Some(DriveMedia::Hdd);
    let open = OverwriteGuards {
        protected: &protected,
        exclusions: &exclusions_none,
    };

    let report = overwrite_file(&fake, open, hdd, &file, &cancel).expect("overwritten");
    let protected_refusal = overwrite_file(&fake, open, hdd, &windows_file, &cancel);

    assert_eq!(report.bytes_written, 100);
    assert!(matches!(
        protected_refusal,
        Err(PrivacyError::Protected { .. })
    ));
    assert_eq!(fake.calls(), vec![PrivacyCall::Overwrite(file.clone())]);

    let exclusions = ExclusionList::from_file(ExclusionFile {
        schema_version: EXCLUSIONS_SCHEMA_VERSION,
        paths: vec![PathExclusion {
            path: file.clone(),
            scope: ExclusionScope::Exact,
        }],
        rules: Vec::new(),
        files: Vec::new(),
    })
    .expect("exclusions");
    let guarded = OverwriteGuards {
        protected: &protected,
        exclusions: &exclusions,
    };
    let excluded_refusal = overwrite_file(&fake, guarded, hdd, &file, &cancel);

    assert!(matches!(
        excluded_refusal,
        Err(PrivacyError::Excluded { .. })
    ));
    assert_eq!(
        fake.calls().len(),
        1,
        "the excluded path never reached the overwriter"
    );
}

#[test]
fn p5_privacy_pages_and_recent_lists_go_through_their_routes_only() {
    let profile = BrowserProfile {
        browser: Browser::Firefox,
        dir: PathBuf::from("X:\\p\\a.default"),
        name: "a.default".to_owned(),
    };
    let items = privacy_items(&[profile]);
    let fake = FakePrivacy::new().with_browser(Browser::Firefox);
    let history = find_item(&items, "firefox.a.default.history").expect("history");
    let recent = find_item(&items, "windows.recent-documents").expect("recent");
    let jump = find_item(&items, "windows.jump-lists").expect("jump");

    open_clear_data_page(history, &fake).expect("page opens");
    clear_recent_item(recent, &fake).expect("recent cleared");
    clear_recent_item(jump, &fake).expect("jump list cleared");
    let page_refused = open_clear_data_page(recent, &fake);
    let recent_refused = clear_recent_item(history, &fake);

    assert!(matches!(
        page_refused,
        Err(PrivacyError::RouteNotOffered { .. })
    ));
    assert!(matches!(
        recent_refused,
        Err(PrivacyError::RouteNotOffered { .. })
    ));
    assert_eq!(
        fake.calls(),
        vec![
            PrivacyCall::OpenPage(Browser::Firefox),
            PrivacyCall::ClearRecentDocuments,
            PrivacyCall::ClearJumpLists(WideText::from_str_units(
                candor_core::privacy::EXPLORER_APP_ID
            )),
        ]
    );
}

#[test]
fn p5_privacy_page_of_a_missing_browser_reports_not_found() {
    let profile = BrowserProfile {
        browser: Browser::Edge,
        dir: PathBuf::from("X:\\p\\Default"),
        name: "Default".to_owned(),
    };
    let items = privacy_items(&[profile]);
    let cookies = find_item(&items, "edge.Default.cookies").expect("cookies");

    let missing = open_clear_data_page(cookies, &FakePrivacy::new());

    assert!(matches!(
        missing,
        Err(PrivacyError::Os(error)) if error.kind() == OsErrorKind::NotFound
    ));
}
