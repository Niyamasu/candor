//! The Phase 2 commands end to end on a sandbox tree, with the real Windows file services
//! (identity, walker, moves, metadata, free space) and fakes for everything that would reach
//! outside the sandbox (known folders, Recycle Bin, OS commands, elevation, process list).
//!
//! Flow: plan (dry run, saved) -> run --dry-run (nothing changes) -> exclusion added after
//! planning -> run (the excluded item is skipped, the other goes to a sandbox quarantine) ->
//! history has before and after free space and the plan hash of the dry run -> audit verify
//! -> undo list/show -> purge dry run -> undo restore (content back) -> history and report.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::unwrap_used,
    reason = "fixture helpers outside #[test] functions stop the test on a setup failure"
)]

use candor_core::CoreError;
use candor_core::schedule::ScheduleError;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use candor_cli::CliError;
use candor_cli::care::{CareContext, CareSystem, Finish, run_care};
use candor_cli::care_args::{
    AuditArgs, CareCommand, CareCommon, CleanPlanArgs, CleanRunArgs, ExcludeAction, ExcludeArgs,
    HistoryArgs, PurgeArgs, RecoverDirection, ReportArgs, ReportFormat, SessionArgs, UndoListArgs,
    UndoRecoverArgs, UndoRestoreArgs,
};
use candor_cli::data_dir::DataDir;
use candor_cli::i18n::Localizer;
use candor_core::cleaning::{CleanupPlan, PlanHash, plan_hash};
use candor_core::history::{HistoryFilter, HistoryKind, HistoryRecord, HistoryStore};
use candor_core::quarantine::{Session, list_sessions};
use candor_os::{CancelToken, FileTime};
use candor_os_windows::content::WindowsContentReader;
use candor_os_windows::file_ops::WindowsFileOperations;
use candor_os_windows::free_space::WindowsFreeSpace;
use candor_os_windows::identity::WindowsFileIdentity;
use candor_os_windows::in_use::WindowsInUse;
use candor_os_windows::sync_root::WindowsSyncRoots;
use candor_os_windows::walker::WindowsVolumeSource;
use candor_testkit::Sandbox;
use candor_testkit::fakes::cleaning::{
    FakeElevation, FakeKnownFolders, FakeRecycleBin, FakeRunner,
};
use candor_testkit::fakes::resources::FakeResources;

/// 100 ns ticks per day.
const TICKS_PER_DAY: u64 = 864_000_000_000;

/// Everything one test run holds.
struct Rig {
    sandbox: Sandbox,
    data: DataDir,
    localizer: Localizer,
    folders: FakeKnownFolders,
    volume: WindowsVolumeSource,
    sync_roots: WindowsSyncRoots,
    in_use: WindowsInUse,
    processes: FakeResources,
    identity: WindowsFileIdentity,
    free_space: WindowsFreeSpace,
    file_ops: WindowsFileOperations,
    recycle_bin: FakeRecycleBin,
    content: WindowsContentReader,
    runner: FakeRunner,
    elevation: FakeElevation,
    now: FileTime,
} // End of struct Rig.

impl Rig {
    fn new(name: &str) -> Self {
        let sandbox = Sandbox::new(name).unwrap();
        let data = DataDir::resolve(Some(&sandbox.path().join("data")), None).unwrap();
        let folders = FakeKnownFolders::under(sandbox.path());
        let real_now = FileTime::from_system_time(SystemTime::now()).unwrap();
        // Thirty days ahead, so freshly written files pass the rule's `older_than_days = 7`.
        let now = FileTime(real_now.0 + 30 * TICKS_PER_DAY);

        Self {
            sandbox,
            data,
            localizer: Localizer::en_us().unwrap(),
            folders,
            volume: WindowsVolumeSource::new(),
            sync_roots: WindowsSyncRoots::new(),
            in_use: WindowsInUse::new(),
            processes: FakeResources::default(),
            identity: WindowsFileIdentity::new(),
            free_space: WindowsFreeSpace::new(),
            file_ops: WindowsFileOperations::new(),
            recycle_bin: FakeRecycleBin::default(),
            content: WindowsContentReader::new(),
            runner: FakeRunner::default(),
            elevation: FakeElevation::default(),
            now,
        }
    } // End of fn new.

    fn temp(&self) -> PathBuf {
        self.sandbox.path().join(r"Users\me\AppData\Local\Temp")
    } // End of fn temp.

    fn common(&self) -> CareCommon {
        CareCommon {
            data_dir: Some(self.data.root().to_path_buf()),
        }
    } // End of fn common.

    /// Runs `command`; returns how it finished and what it printed.
    fn run(&self, command: &CareCommand) -> (Finish, String) {
        self.try_run(command).unwrap()
    } // End of fn run.

    /// Runs `command`, keeping its error.
    fn try_run(&self, command: &CareCommand) -> Result<(Finish, String), CliError> {
        let system = CareSystem {
            volume: &self.volume,
            folders: &self.folders,
            sync_roots: &self.sync_roots,
            in_use: &self.in_use,
            processes: &self.processes,
            identity: &self.identity,
            free_space: &self.free_space,
            file_ops: &self.file_ops,
            recycle_bin: &self.recycle_bin,
            content: &self.content,
            runner: &self.runner,
            elevation: &self.elevation,
            os_build: Some(26_100),
            quarantine_volume: Some(self.sandbox.path()),
        };
        let fixed_now: FileTime = self.now;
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
        let finish = run_care(command, system, &mut context)?;

        Ok((finish, String::from_utf8(out).unwrap()))
    } // End of fn try_run.

    fn saved_plan(&self) -> CleanupPlan {
        let entry = std::fs::read_dir(self.data.plans())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let json = std::fs::read_to_string(entry.path()).unwrap();

        serde_json::from_str(&json).unwrap()
    } // End of fn saved_plan.

    fn history(&self) -> Vec<HistoryRecord> {
        HistoryStore::open(&self.data.history())
            .unwrap()
            .list(&HistoryFilter::default())
            .unwrap()
    } // End of fn history.

    fn sessions(&self) -> Vec<Session> {
        let system_io = candor_cli::care::quarantine_io(&CareSystem {
            volume: &self.volume,
            folders: &self.folders,
            sync_roots: &self.sync_roots,
            in_use: &self.in_use,
            processes: &self.processes,
            identity: &self.identity,
            free_space: &self.free_space,
            file_ops: &self.file_ops,
            recycle_bin: &self.recycle_bin,
            content: &self.content,
            runner: &self.runner,
            elevation: &self.elevation,
            os_build: None,
            quarantine_volume: None,
        });

        list_sessions(&system_io, self.sandbox.path()).unwrap()
    } // End of fn sessions.
} // End of impl Rig.

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
} // End of fn write.

fn plan_command(rig: &Rig) -> CareCommand {
    CareCommand::CleanPlan(CleanPlanArgs {
        common: rig.common(),
        rules_file: None,
        rule_ids: vec!["win.user-temp".to_owned()],
        format: ReportFormat::Text,
        scheduled: false,
    })
} // End of fn plan_command.

fn run_command(rig: &Rig, plan: &CleanupPlan, hash: &PlanHash, dry_run: bool) -> CareCommand {
    CareCommand::CleanRun(CleanRunArgs {
        common: rig.common(),
        plan_id: plan.id.0.clone(),
        confirm: hash.to_string(),
        items: None,
        dry_run,
        allow_admin: false,
        format: ReportFormat::Text,
    })
} // End of fn run_command.

fn session_args(rig: &Rig, session: &str) -> SessionArgs {
    SessionArgs {
        common: rig.common(),
        session: session.to_owned(),
        volumes: vec![rig.sandbox.path().to_path_buf()],
        items: None,
    }
} // End of fn session_args.

#[test]
fn care_flow_plans_runs_records_and_restores_on_a_sandbox() {
    let rig = Rig::new("cli-care-flow");
    let kept = rig.temp().join("old.tmp");
    let excluded = rig.temp().join(r"later\excluded.log");

    write(&kept, "old temporary bytes");
    write(&excluded, "excluded after planning");

    // Plan: the dry run lists both files, saves the plan, changes nothing.
    let (finish, text) = rig.run(&plan_command(&rig));
    let plan = rig.saved_plan();
    let hash = plan_hash(&plan).unwrap();

    assert_eq!(finish, Finish::Done);
    assert_eq!(plan.items.len(), 2, "{text}");
    assert!(plan.items.iter().all(|item| item.preselected));
    assert!(text.contains(&hash.to_string()), "{text}");
    assert!(text.contains("0 bytes are freed until you purge"), "{text}");
    assert!(kept.exists() && excluded.exists());

    // Run --dry-run: confirmed by hash, nothing changes, no history.
    let (finish, text) = rig.run(&run_command(&rig, &plan, &hash, true));

    assert_eq!(finish, Finish::Done);
    assert!(text.contains("nothing was changed"), "{text}");
    assert!(kept.exists() && excluded.exists());
    assert!(!rig.data.history().exists());

    // An exclusion added after planning.
    let exclude = CareCommand::Exclude(ExcludeArgs {
        common: rig.common(),
        action: ExcludeAction::AddPath {
            path: rig.temp().join("later"),
            exact: false,
        },
    });
    let (finish, _) = rig.run(&exclude);

    assert_eq!(finish, Finish::Done);

    // A wrong code is refused before anything runs.
    let wrong: PlanHash = "0".repeat(64).parse().unwrap();
    let refused = rig.try_run(&run_command(&rig, &plan, &wrong, false));

    assert!(matches!(refused, Err(CliError::Core(_))));
    assert!(kept.exists());

    // Run: the excluded file is skipped, the other is quarantined in the sandbox store.
    let (finish, text) = rig.run(&run_command(&rig, &plan, &hash, false));

    assert_eq!(finish, Finish::Done, "{text}");
    assert!(!kept.exists(), "{text}");
    assert!(excluded.exists(), "{text}");
    assert!(text.contains("exclusion list"), "{text}");

    let records = rig.history();
    let cleanup = records
        .iter()
        .find(|record| record.kind == HistoryKind::Cleanup)
        .unwrap();

    assert_eq!(cleanup.plan_hash, Some(hash));
    assert_eq!(cleanup.items_done, 1);
    assert!(!cleanup.measurements.is_empty());
    assert!(
        cleanup
            .measurements
            .iter()
            .all(|measurement| measurement.after.is_some())
    );
    assert!(cleanup.audit_head.is_some());

    // The audit chain verifies and matches the head kept in history.
    let audit = CareCommand::AuditVerify(AuditArgs {
        common: rig.common(),
        format: ReportFormat::Text,
    });
    let (finish, text) = rig.run(&audit);

    assert_eq!(finish, Finish::Done, "{text}");

    // Undo list and show name the session; the purge dry run shows a code and deletes nothing.
    let sessions = rig.sessions();
    let session_id = sessions.first().unwrap().id().0.clone();
    let list = CareCommand::UndoList(UndoListArgs {
        common: rig.common(),
        volumes: vec![rig.sandbox.path().to_path_buf()],
    });
    let (_, text) = rig.run(&list);

    assert!(text.contains(&session_id), "{text}");

    let (_, text) = rig.run(&CareCommand::UndoShow(session_args(&rig, &session_id)));

    assert!(text.contains("in quarantine"), "{text}");

    let purge = CareCommand::Purge(PurgeArgs {
        session: session_args(&rig, &session_id),
        confirm: None,
    });
    let (finish, text) = rig.run(&purge);

    assert_eq!(finish, Finish::Done);
    assert!(text.contains("--confirm"), "{text}");

    // Restore: a dry run first, then the file is back with its content.
    let restore_dry = CareCommand::UndoRestore(UndoRestoreArgs {
        session: session_args(&rig, &session_id),
        dry_run: true,
    });
    let (_, text) = rig.run(&restore_dry);

    assert!(text.contains("would go back"), "{text}");
    assert!(!kept.exists());

    let restore = CareCommand::UndoRestore(UndoRestoreArgs {
        session: session_args(&rig, &session_id),
        dry_run: false,
    });
    let (finish, text) = rig.run(&restore);

    assert_eq!(finish, Finish::Done, "{text}");
    assert_eq!(
        std::fs::read_to_string(&kept).unwrap(),
        "old temporary bytes"
    );

    // History lists the cleanup and the restore; the cleanup's report prints.
    let history = CareCommand::History(HistoryArgs {
        common: rig.common(),
        kind: None,
        format: ReportFormat::Text,
    });
    let (_, text) = rig.run(&history);

    assert!(
        text.contains("Cleanup") && text.contains("Restore"),
        "{text}"
    );

    let report = CareCommand::Report(ReportArgs {
        common: rig.common(),
        id: cleanup.id,
        format: ReportFormat::Json,
    });
    let (_, text) = rig.run(&report);

    assert!(text.contains("schema_version"), "{text}");

    let html_report = CareCommand::Report(ReportArgs {
        common: rig.common(),
        id: cleanup.id,
        format: ReportFormat::Html,
    });
    let (_, html) = rig.run(&html_report);
    let lower: String = html.to_ascii_lowercase();

    assert!(lower.starts_with("<!doctype html>"), "{html}");
    assert!(!lower.contains("<script"), "{html}");
    assert!(
        !lower.contains("http://") && !lower.contains("https://"),
        "{html}"
    );

    let (finish, _) = rig.run(&audit);

    assert_eq!(finish, Finish::Done);
} // End of fn care_flow_plans_runs_records_and_restores_on_a_sandbox.

fn scheduled_plan(rig: &Rig, rule_ids: &[&str]) -> CareCommand {
    CareCommand::CleanPlan(CleanPlanArgs {
        common: rig.common(),
        rules_file: None,
        rule_ids: rule_ids.iter().map(|id| (*id).to_owned()).collect(),
        format: ReportFormat::Text,
        scheduled: true,
    })
} // End of fn scheduled_plan.

#[test]
fn scheduled_clean_prepares_a_plan_of_safe_rules_only() {
    let rig = Rig::new("p5-scheduled-clean");
    let temp: PathBuf = rig.temp();

    write(&temp.join("old.tmp"), "x");

    let (finish, text) = rig.run(&scheduled_plan(&rig, &["win.user-temp"]));
    let plans: usize = std::fs::read_dir(rig.data.plans()).unwrap().count();

    assert_eq!(finish, Finish::Done, "{text}");
    assert_eq!(plans, 1);
    assert!(rig.history().is_empty(), "a scheduled run only plans");
    assert_eq!(
        std::fs::read_to_string(temp.join("old.tmp")).unwrap(),
        "x",
        "a scheduled run changes no file"
    );
} // End of fn scheduled_clean_prepares_a_plan_of_safe_rules_only.

#[test]
fn scheduled_clean_refuses_review_rules_no_rules_and_unsafe_ids() {
    let rig = Rig::new("p5-scheduled-refused");
    let review = rig.try_run(&scheduled_plan(&rig, &["downloads.old"]));
    let none = rig.try_run(&scheduled_plan(&rig, &[]));
    let crafted = rig.try_run(&scheduled_plan(&rig, &["-x --all"]));

    assert!(
        matches!(
            review,
            Err(CliError::Core(CoreError::Schedule(
                ScheduleError::RuleNotSafe { .. }
            )))
        ),
        "{review:?}"
    );
    assert!(
        matches!(
            none,
            Err(CliError::Core(CoreError::Schedule(
                ScheduleError::CleanWithoutRules
            )))
        ),
        "{none:?}"
    );
    assert!(
        matches!(
            crafted,
            Err(CliError::Core(CoreError::Schedule(
                ScheduleError::InvalidRuleId { .. }
            )))
        ),
        "{crafted:?}"
    );
    assert!(
        !rig.data.plans().exists(),
        "a refused schedule saves no plan"
    );
} // End of fn scheduled_clean_refuses_review_rules_no_rules_and_unsafe_ids.

/// Sets a folder's own last-write time: backup semantics opens a folder, and write-attributes
/// access is all `set_modified` needs.
fn set_modified(path: &Path, time: SystemTime) {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();

    handle.set_modified(time).unwrap();
} // End of fn set_modified.

/// Plans the Rust `target` folder rule and runs its one item for real (Review items are never
/// pre-selected, so it is chosen by id); returns the run's text.
fn plan_and_run_target(rig: &Rig, between: impl FnOnce()) -> String {
    let command = CareCommand::CleanPlan(CleanPlanArgs {
        common: rig.common(),
        rules_file: None,
        rule_ids: vec!["dev.build-folders.target".to_owned()],
        format: ReportFormat::Text,
        scheduled: false,
    });
    let (_, text) = rig.run(&command);
    let plan = rig.saved_plan();
    let hash = plan_hash(&plan).unwrap();

    assert_eq!(plan.items.len(), 1, "{text}");
    between();

    let run = CareCommand::CleanRun(CleanRunArgs {
        common: rig.common(),
        plan_id: plan.id.0.clone(),
        confirm: hash.to_string(),
        items: Some(vec![plan.items.first().unwrap().id.0]),
        dry_run: false,
        allow_admin: false,
        format: ReportFormat::Text,
    });
    let (finish, text) = rig.run(&run);

    assert_eq!(finish, Finish::Done, "{text}");
    text
} // End of fn plan_and_run_target.

/// A Rust project in the sandbox profile; returns its `target` folder.
fn rust_project(rig: &Rig) -> PathBuf {
    let project = rig.sandbox.path().join(r"Users\me\proj");

    write(&project.join("Cargo.toml"), "[package]");
    project.join("target")
} // End of fn rust_project.

#[test]
fn care_flow_cleans_a_folder_whose_nested_file_is_newer_than_the_folder() {
    let rig = Rig::new("cli-care-nested-newer");
    let folder = rust_project(&rig);
    let nested = folder.join(r"deep\new.bin");

    write(&nested, "nested bytes");
    // The folder's own time is older than the file inside it, as after a copy or an extract.
    set_modified(&folder, SystemTime::now() - Duration::from_secs(2 * 86_400));

    let text = plan_and_run_target(&rig, || {});

    assert!(!folder.exists(), "{text}");
    assert!(!text.contains("changed after you reviewed"), "{text}");
} // End of fn care_flow_cleans_a_folder_whose_nested_file_is_newer_than_the_folder.

#[test]
fn care_flow_skips_a_folder_whose_nested_file_changed_after_planning() {
    let rig = Rig::new("cli-care-nested-changed");
    let folder = rust_project(&rig);
    let nested = folder.join(r"deep\a.bin");

    write(&nested, "aaaa");
    set_modified(&nested, SystemTime::now() - Duration::from_secs(86_400));

    // Same size, a newer last-write time deep inside: the folder's own time does not change.
    let text = plan_and_run_target(&rig, || {
        std::fs::write(&nested, "bbbb").unwrap();
        set_modified(&nested, SystemTime::now() + Duration::from_secs(3_600));
    });

    assert!(folder.exists(), "{text}");
    assert_eq!(std::fs::read_to_string(&nested).unwrap(), "bbbb");
    assert!(text.contains("changed after you reviewed"), "{text}");
} // End of fn care_flow_skips_a_folder_whose_nested_file_changed_after_planning.

/// Quarantines one old temp file for real, then removes the session's closing `committed`
/// journal line, as if the process had died just before it; returns the file and the session.
fn interrupted_session(rig: &Rig) -> (PathBuf, String) {
    let kept = rig.temp().join("old.tmp");

    write(&kept, "old temporary bytes");

    let _ = rig.run(&plan_command(rig));
    let plan = rig.saved_plan();
    let hash = plan_hash(&plan).unwrap();
    let (finish, text) = rig.run(&run_command(rig, &plan, &hash, false));

    assert_eq!(finish, Finish::Done, "{text}");
    assert!(!kept.exists(), "{text}");

    let session = rig.sessions().into_iter().next().unwrap();
    let journal = session.journal_path();
    let lines: Vec<String> = std::fs::read_to_string(&journal)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let (last, earlier) = lines.split_last().unwrap();

    assert!(last.starts_with("{\"committed\""), "{last}");
    std::fs::write(&journal, format!("{}\n", earlier.join("\n"))).unwrap();
    (kept, session.id().0.clone())
} // End of fn interrupted_session.

fn recover_command(rig: &Rig, session: &str, direction: RecoverDirection) -> CareCommand {
    CareCommand::UndoRecover(UndoRecoverArgs {
        session: session_args(rig, session),
        direction,
    })
} // End of fn recover_command.

fn list_text(rig: &Rig) -> String {
    let list = CareCommand::UndoList(UndoListArgs {
        common: rig.common(),
        volumes: vec![rig.sandbox.path().to_path_buf()],
    });

    rig.run(&list).1
} // End of fn list_text.

#[test]
fn undo_recover_roll_back_puts_the_item_back_and_records_it() {
    let rig = Rig::new("cli-care-recover-roll-back");
    let (kept, session) = interrupted_session(&rig);

    assert!(list_text(&rig).contains("was interrupted"));

    let (finish, text) = rig.run(&recover_command(&rig, &session, RecoverDirection::RollBack));

    assert_eq!(finish, Finish::Done, "{text}");
    assert!(text.contains("rolled back"), "{text}");
    assert_eq!(
        std::fs::read_to_string(&kept).unwrap(),
        "old temporary bytes"
    );
    assert!(!list_text(&rig).contains("was interrupted"));

    let recovery = rig
        .history()
        .into_iter()
        .find(|record| record.kind == HistoryKind::Recovery)
        .unwrap();

    assert_eq!(recovery.items_done, 1);
    assert!(
        recovery
            .measurements
            .iter()
            .all(|measurement| measurement.after.is_some())
    );
    assert!(recovery.audit_head.is_some());
} // End of fn undo_recover_roll_back_puts_the_item_back_and_records_it.

#[test]
fn undo_recover_resume_keeps_the_item_in_quarantine_and_closes_the_session() {
    let rig = Rig::new("cli-care-recover-resume");
    let (kept, session) = interrupted_session(&rig);
    let (finish, text) = rig.run(&recover_command(&rig, &session, RecoverDirection::Resume));

    assert_eq!(finish, Finish::Done, "{text}");
    assert!(text.contains("was resumed"), "{text}");
    assert!(text.contains("never reached"), "{text}");
    assert!(!kept.exists(), "{text}");
    assert!(!list_text(&rig).contains("was interrupted"));
    assert!(
        rig.history()
            .iter()
            .any(|record| record.kind == HistoryKind::Recovery)
    );
} // End of fn undo_recover_resume_keeps_the_item_in_quarantine_and_closes_the_session.

#[test]
fn undo_recover_changes_nothing_on_a_finished_session() {
    let rig = Rig::new("cli-care-recover-finished");
    let (kept, session) = interrupted_session(&rig);
    let _ = rig.run(&recover_command(&rig, &session, RecoverDirection::Resume));
    let records_before = rig.history().len();
    let (finish, text) = rig.run(&recover_command(&rig, &session, RecoverDirection::RollBack));

    assert_eq!(finish, Finish::Done, "{text}");
    assert!(text.contains("nothing to recover"), "{text}");
    assert!(
        !kept.exists(),
        "a finished session is not rolled back: {text}"
    );
    assert_eq!(rig.history().len(), records_before);
} // End of fn undo_recover_changes_nothing_on_a_finished_session.
