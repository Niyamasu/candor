//! Kill tests (D6): the test binary re-executes itself inside a sandbox; the child runs a whole
//! quarantine session, a restore and a purge on real files and calls `std::process::abort()`
//! right after checkpoint N (every durable journal record and every side effect). The parent
//! then resumes, and in a second sandbox rolls back, and checks that every item is in exactly
//! one consistent place, for every N.
//!
//! Run serially (nextest test group `quarantine-kill`): each case starts child processes.

#![forbid(unsafe_code)]

#[cfg(test)]
#[cfg(windows)]
mod quarantine_kill {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitStatus};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use candor_core::cleaning::{
        CleanupPlan, ConfirmChannel, ConfirmedPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION,
        PlanAction, PlanId, PlanItem, PlanTotals, RuleRef, plan_hash,
    };
    use candor_core::execute::routes::{QuarantineRoute, VerifiedItem};
    use candor_core::quarantine::journal::IntentItem;
    use candor_core::quarantine::{
        Checkpoint, ConfirmedPurge, FsJournal, ItemState, JournalObserver, NoObserver,
        QuarantineIo, QuarantineStore, ResumeCheck, Session, SessionPhase, SessionState,
        SystemClock, plan_purge, purge, restore, resume, roll_back, unfinished_sessions,
    };
    use candor_os::{
        FileIdentity, FileIdentityInfo, FileKey, FileTime, Message, OsError, OsErrorKind,
        OsOperation, OsTarget, VolumeSource,
    };
    use candor_os_windows::walker::WindowsVolumeSource;
    use candor_rules::{RiskLevel, RuleSetHash};
    use candor_testkit::{GuardEnv, Sandbox, SandboxFileOps};

    const STEP_VAR: &str = "CANDOR_QUARANTINE_KILL_STEP";
    const DIR_VAR: &str = "CANDOR_QUARANTINE_KILL_DIR";
    const WHERE_FILE: &str = "where.txt";
    const CHILD_TEST: &str = "quarantine_kill::child_runs_the_scenario_until_killed";
    const CHILD_DEADLINE: Duration = Duration::from_secs(120);

    /// The items of the scenario: (relative path, content of the file or of `x.o` in the folder).
    const FILE_A: &str = r"data\a.txt";
    const FILE_B: &str = r"data\b.txt";
    const FOLDER: &str = r"data\build";

    /// Counts checkpoints and aborts the process after `stop_after` of them (0 = never).
    struct KillSwitch {
        stop_after: u64,
        seen: AtomicU64,
    }

    impl JournalObserver for KillSwitch {
        fn checkpoint(&self, _point: Checkpoint<'_>) {
            let seen = self.seen.fetch_add(1, Ordering::SeqCst) + 1;

            if self.stop_after != 0 && seen == self.stop_after {
                std::process::abort();
            }
        }
    }

    struct AllowAll;

    impl ResumeCheck for AllowAll {
        fn may_move(&self, _item: &IntentItem, _identity: &FileIdentityInfo) -> bool {
            true
        }
    }

    /// Real file keys (volume serial and file id by handle), stable across renames.
    fn windows_keys() -> candor_testkit::fakes::KeySource {
        let source = WindowsVolumeSource::new();

        Box::new(move |path: &Path| {
            let metadata = source.metadata(path)?;

            metadata.file_key.ok_or_else(|| {
                OsError::new(
                    OsOperation::IdentifyFile,
                    OsTarget::Path(path.to_path_buf()),
                    OsErrorKind::Other,
                )
            })
        })
    }

    fn io<'a>(ops: &'a SandboxFileOps<'a>, observer: &'a dyn JournalObserver) -> QuarantineIo<'a> {
        QuarantineIo {
            files: ops,
            identity: ops,
            content: ops,
            listing: ops,
            journal: &FsJournal,
            clock: &SystemClock,
            observer,
        }
    }

    fn rule() -> RuleRef {
        RuleRef {
            rule_id: "test.rule".to_owned(),
            rule_version: "1".to_owned(),
            ruleset_id: "test".to_owned(),
            ruleset_version: "1".to_owned(),
            ruleset_hash: RuleSetHash::of_bytes(b"test"),
        }
    }

    fn plan(root: &Path, keys: &[(PathBuf, FileKey, ItemKind)]) -> ConfirmedPlan {
        let items: Vec<PlanItem> = keys
            .iter()
            .zip(0_u32..)
            .map(|((path, key, kind), index)| PlanItem {
                id: ItemId(index),
                path: path.clone(),
                file_key: Some(*key),
                kind: *kind,
                logical_size: 1,
                allocated_size: 1,
                last_write: None,
                link_count: 1,
                reason: Message::new("plan-reason-file").with_arg("rule", "test.rule"),
                risk: RiskLevel::Safe,
                action: PlanAction::Quarantine,
                rule: rule(),
                cloud_warning: None,
                preselected: true,
            })
            .collect();
        let ids: Vec<ItemId> = items.iter().map(|item| item.id).collect();
        let plan = CleanupPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            id: PlanId(format!("kill-{}", root.display())),
            created_at: FileTime(1),
            items,
            skipped: Vec::new(),
            totals: PlanTotals::default(),
            limitations: Vec::new(),
        };
        let hash = plan_hash(&plan).unwrap();

        ConfirmedPlan::confirm(plan, &hash, &ids, ConfirmChannel::Cli, FileTime(2)).unwrap()
    }

    /// Creates the scenario's files under `root`.
    fn create_tree(root: &Path) {
        fs::create_dir_all(root.join(r"data\build\sub")).unwrap();
        fs::write(root.join(FILE_A), b"alpha").unwrap();
        fs::write(root.join(FILE_B), b"bravo").unwrap();
        fs::write(root.join(r"data\build\x.o"), b"x-object").unwrap();
        fs::write(root.join(r"data\build\sub\y.o"), b"y-object").unwrap();
    }

    /// Quarantines the three items, restores item 0 and purges item 1.
    fn run_scenario(root: &Path, ops: &SandboxFileOps<'_>, observer: &dyn JournalObserver) {
        let io = io(ops, observer);
        let lines: Vec<(PathBuf, FileKey, ItemKind)> = [
            (FILE_A, ItemKind::File),
            (FILE_B, ItemKind::File),
            (FOLDER, ItemKind::Directory),
        ]
        .iter()
        .map(|(relative, kind)| {
            let path = root.join(relative);
            let key = ops.identify(&path).unwrap().key;

            (path, key, *kind)
        })
        .collect();
        let confirmed = plan(root, &lines);
        let mut store = QuarantineStore::open(root, io).unwrap();
        let id = store.begin(&confirmed).unwrap();

        for item in confirmed.selected_items() {
            let identity = ops.identify(&item.path).unwrap();

            store
                .quarantine(&VerifiedItem {
                    item,
                    identity: &identity,
                })
                .unwrap();
        }

        store.commit().unwrap();

        let session = Session::new(root, id).unwrap();

        restore(&io, &session, &[ItemId(0)]).unwrap();

        let purge_plan = plan_purge(&io, &session, Some(&[ItemId(1)])).unwrap();
        let confirmed_purge =
            ConfirmedPurge::confirm(purge_plan.clone(), &purge_plan.hash).unwrap();

        purge(&io, &session, &confirmed_purge).unwrap();
    }

    /// The child: runs the scenario in its own sandbox inside `DIR_VAR` and aborts at a step.
    #[test]
    fn child_runs_the_scenario_until_killed() {
        let (Some(step), Some(dir)) = (std::env::var_os(STEP_VAR), std::env::var_os(DIR_VAR))
        else {
            return;
        };
        let stop_after: u64 = step.to_str().unwrap().parse().unwrap();
        let mut sandbox =
            Sandbox::create_in(Path::new(&dir), "child", GuardEnv::from_env()).unwrap();

        sandbox.keep();
        fs::write(
            Path::new(&dir).join(WHERE_FILE),
            sandbox.path().as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        create_tree(sandbox.path());

        let ops = SandboxFileOps::new(&sandbox).with_key_source(windows_keys());
        let switch = KillSwitch {
            stop_after,
            seen: AtomicU64::new(0),
        };

        run_scenario(sandbox.path(), &ops, &switch);
    }

    /// Starts the child for `step` in `dir` and waits for it (bounded).
    fn run_child(dir: &Path, step: u64) -> ExitStatus {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(STEP_VAR, step.to_string())
            .env(DIR_VAR, dir)
            .spawn()
            .unwrap();
        let started = Instant::now();

        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }

            if started.elapsed() > CHILD_DEADLINE {
                child.kill().unwrap();
                panic!("child for step {step} did not finish");
            }

            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// How many checkpoints the whole scenario has.
    fn count_checkpoints() -> u64 {
        let sandbox = Sandbox::new("q-kill-count").unwrap();

        create_tree(sandbox.path());

        let ops = SandboxFileOps::new(&sandbox).with_key_source(windows_keys());
        let counter = KillSwitch {
            stop_after: 0,
            seen: AtomicU64::new(0),
        };

        run_scenario(sandbox.path(), &ops, &counter);
        counter.seen.load(Ordering::SeqCst)
    }

    /// Where one item is after recovery.
    #[derive(Debug, PartialEq, Eq)]
    enum Place {
        Home,
        Stored,
        Purged,
    }

    /// Checks every item is in exactly one consistent place and returns the places.
    fn places(root: &Path, ops: &SandboxFileOps<'_>) -> Vec<Place> {
        let io = io(ops, &NoObserver);

        assert!(unfinished_sessions(&io, root).unwrap().is_empty());

        let sessions = candor_core::quarantine::list_sessions(&io, root).unwrap();

        assert_eq!(sessions.len(), 1, "exactly one session was begun");

        let state = SessionState::load(&io, &sessions[0]).unwrap();
        let expected: [(&str, &[u8]); 3] = [
            (FILE_A, b"alpha"),
            (FILE_B, b"bravo"),
            (r"data\build\x.o", b"x-object"),
        ];

        expected
            .iter()
            .zip(0_u32..)
            .map(|((relative, content), index)| {
                place_of(root, &state, ItemId(index), relative, content)
            })
            .collect()
    }

    fn place_of(
        root: &Path,
        state: &SessionState,
        item: ItemId,
        relative: &str,
        content: &[u8],
    ) -> Place {
        let home_file = root.join(relative);
        let at_home = fs::read(&home_file).ok().as_deref() == Some(content);
        let item_state = &state.items[&item];

        match item_state {
            ItemState::Original | ItemState::Restored { .. } => {
                assert!(at_home, "item {item:?} should be at home: {item_state:?}");
                Place::Home
            }
            ItemState::Stored(prepared) => {
                assert!(!at_home, "item {item:?} is both home and stored");

                let stored = &prepared.entry.stored_path;
                let stored_file = if item == ItemId(2) {
                    stored.join("x.o")
                } else {
                    stored.clone()
                };

                assert_eq!(fs::read(stored_file).unwrap(), content);
                Place::Stored
            }
            ItemState::Purged => {
                assert!(!at_home && !prepared_exists(state, item));
                Place::Purged
            }
            pending => panic!("item {item:?} still pending: {pending:?}"),
        }
    }

    fn prepared_exists(state: &SessionState, item: ItemId) -> bool {
        state.session.stored_path(item).exists()
    }

    /// Kills the child at `step`, recovers in `direction`, and checks the result.
    fn kill_and_recover(step: u64, total: u64, resume_it: bool) {
        let sandbox = Sandbox::new("q-kill").unwrap();
        let status = run_child(sandbox.path(), step);
        let should_die = step <= total;

        assert_eq!(!status.success(), should_die, "step {step}: {status:?}");

        let root = PathBuf::from(fs::read_to_string(sandbox.path().join(WHERE_FILE)).unwrap());
        let ops = SandboxFileOps::new(&sandbox).with_key_source(windows_keys());
        let io = io(&ops, &NoObserver);
        let unfinished = unfinished_sessions(&io, &root).unwrap();
        let was_open = unfinished
            .iter()
            .map(|session| SessionState::load(&io, session).unwrap().phase)
            .any(|phase| phase == SessionPhase::Open);

        for session in &unfinished {
            if resume_it {
                resume(&io, session, &AllowAll).unwrap();
            } else {
                roll_back(&io, session).unwrap();
            }
        }

        let found = places(&root, &ops);

        if was_open && resume_it {
            assert_eq!(
                found,
                [Place::Stored, Place::Stored, Place::Stored],
                "step {step}"
            );
        }

        if was_open && !resume_it {
            assert_eq!(
                found,
                [Place::Home, Place::Home, Place::Home],
                "step {step}"
            );
        }
    }

    #[test]
    fn every_kill_point_resumes_and_rolls_back_consistently() {
        let total = count_checkpoints();

        assert_eq!(
            total, 17,
            "intent, 3 x (moving, rename, moved), committed, 3 restore, 3 purge"
        );

        for step in 1..=total {
            kill_and_recover(step, total, true);
            kill_and_recover(step, total, false);
        }
    }
}
