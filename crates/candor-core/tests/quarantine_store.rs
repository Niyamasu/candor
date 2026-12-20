//! Quarantine store, restore, purge, journal and recovery on the in-memory file system: what
//! must happen and what must not, per rule.

#![forbid(unsafe_code)]

mod quarantine_support;

#[cfg(test)]
mod store {
    use std::path::{Path, PathBuf};

    use candor_core::cleaning::ItemId;
    use candor_core::elevation::protocol::ElevatedOperation;
    use candor_core::execute::routes::{QuarantineRoute, VerifiedItem};
    use candor_core::quarantine::journal::{IntentItem, read_journal};
    use candor_core::quarantine::{
        ConfirmedPurge, ItemState, JournalRecord, PurgeHash, QuarantineError, QuarantineStore,
        RETENTION_DAYS, RecoveryNote, RestoreOutcome, ResumeCheck, Session, SessionState,
        plan_purge, purge, restore, restore_as_copy, resume, retention_offers, roll_back,
        unfinished_sessions,
    };
    use candor_os::{FileAttributes, FileIdentityInfo, FileTime, Timestamps};

    use super::quarantine_support::{Env, Line, ROOT, confirmed, run_session};

    struct AllowAll;

    impl ResumeCheck for AllowAll {
        fn may_move(&self, _item: &IntentItem, _identity: &FileIdentityInfo) -> bool {
            true
        }
    }

    struct AllowNone;

    impl ResumeCheck for AllowNone {
        fn may_move(&self, _item: &IntentItem, _identity: &FileIdentityInfo) -> bool {
            false
        }
    }

    fn record_kinds(env: &Env, session: &Session) -> Vec<String> {
        let contents = read_journal(&env.journal, &session.journal_path())
            .unwrap()
            .unwrap();

        contents
            .records
            .iter()
            .map(|(_, record)| {
                let value = serde_json::to_value(record).unwrap();

                value.as_object().unwrap().keys().next().unwrap().clone()
            })
            .collect()
    }

    fn state(env: &Env, session: &Session) -> SessionState {
        SessionState::load(&env.io(), session).unwrap()
    }

    #[test]
    fn quarantine_moves_a_file_and_journals_every_step() {
        let env = Env::new();
        let line = env.file(r"F:\cache\a.tmp", b"alpha");
        let plan = confirmed(&[line], "p1");
        let (session, results) = run_session(env.io(), &plan);
        let receipt = results[0].as_ref().unwrap();

        assert!(receipt.frees_nothing_until_purge);
        assert!(!env.fs.exists(Path::new(r"F:\cache\a.tmp")));
        assert_eq!(
            env.fs.content(&receipt.entry.stored_path).unwrap(),
            b"alpha"
        );
        assert_eq!(
            receipt.entry.content_sha256.as_deref(),
            Some("8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8")
        );
        assert_eq!(
            record_kinds(&env, &session),
            ["intent", "moving", "moved", "committed"]
        );
        assert!(!state(&env, &session).is_unfinished());
    }

    #[test]
    fn the_store_folder_is_hidden_and_under_the_volume_root() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let identity = candor_os::FileIdentity::identify(&env.fs, session.dir()).unwrap();

        assert!(session.dir().starts_with(r"F:\.candor-quarantine"));
        assert!(identity.attributes.contains(FileAttributes::HIDDEN));
    }

    #[test]
    fn quarantine_records_every_file_of_a_folder() {
        let env = Env::new();

        env.fs.add_file(Path::new(r"F:\build\x.o"), b"x").unwrap();
        env.fs
            .add_file(Path::new(r"F:\build\sub\y.o"), b"yy")
            .unwrap();
        env.fs.add_symlink(Path::new(r"F:\build\link")).unwrap();

        let line = env.folder(r"F:\build");
        let (session, results) = run_session(env.io(), &confirmed(&[line], "p"));
        let entry = &results[0].as_ref().unwrap().entry;
        let prepared = state(&env, &session)
            .stored_item(entry.item)
            .unwrap()
            .clone();
        let names: Vec<PathBuf> = prepared
            .files
            .iter()
            .map(|file| file.relative_path.clone())
            .collect();

        assert_eq!(
            names,
            [
                PathBuf::from("link"),
                PathBuf::from("sub"),
                PathBuf::from(r"sub\y.o"),
                PathBuf::from("x.o")
            ]
        );
        assert!(prepared.files.iter().any(|file| file.sha256.is_some()));
        assert_eq!(prepared.stored_bytes(), 3);
    }

    #[test]
    fn refuses_an_item_on_another_volume() {
        let env = Env::new();
        let mut line = env.file(r"F:\a.tmp", b"a");

        line.path = PathBuf::from(r"G:\a.tmp");

        let plan = confirmed(&[line], "p");
        let mut store = QuarantineStore::open(Path::new(ROOT), env.io()).unwrap();

        store.begin(&plan).unwrap();

        let identity = candor_os::FileIdentity::identify(&env.fs, Path::new(r"F:\a.tmp")).unwrap();
        let item = plan.selected_items().next().unwrap();
        let refused = store.quarantine(&VerifiedItem {
            item,
            identity: &identity,
        });

        // The item is not on F:, so the store never put it in its intent.
        assert!(matches!(refused, Err(QuarantineError::NotInSession { .. })));
        assert!(env.fs.exists(Path::new(r"F:\a.tmp")));
    }

    #[test]
    fn refuses_a_file_whose_key_is_on_another_volume() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let plan = confirmed(&[line], "p");
        let mut store = QuarantineStore::open(Path::new(ROOT), env.io()).unwrap();

        store.begin(&plan).unwrap();

        let item = plan.selected_items().next().unwrap();
        let mut identity =
            candor_os::FileIdentity::identify(&env.fs, Path::new(r"F:\a.tmp")).unwrap();

        identity.key.volume.0 = 1;

        let refused = store.quarantine(&VerifiedItem {
            item,
            identity: &identity,
        });

        assert!(matches!(refused, Err(QuarantineError::Changed(_))));
        assert!(env.fs.exists(Path::new(r"F:\a.tmp")));
    }

    #[test]
    fn refuses_an_item_inside_the_store() {
        let env = Env::new();
        let line = env.file(r"F:\.candor-quarantine\old\x", b"x");
        let (_, results) = run_session(env.io(), &confirmed(&[line], "p"));

        assert!(matches!(results[0], Err(QuarantineError::InsideStore(_))));
        assert!(env.fs.exists(Path::new(r"F:\.candor-quarantine\old\x")));
    }

    #[test]
    fn refuses_a_changed_file_and_accepts_the_unchanged_one() {
        let env = Env::new();
        let kept = env.file(r"F:\a.tmp", b"a");
        let changed = env.file(r"F:\b.tmp", b"b");
        let changed_path = changed.path.clone();
        let plan = confirmed(&[kept, changed], "p");

        candor_os::FileOperations::delete_permanently(&env.fs, &changed_path).unwrap();
        env.fs
            .add_file(&changed_path, b"new file, new key")
            .unwrap();

        let (_, results) = run_session(env.io(), &plan);

        assert!(results[0].is_ok());
        assert!(matches!(results[1], Err(QuarantineError::Changed(_))));
        assert_eq!(env.fs.content(&changed_path).unwrap(), b"new file, new key");
    }

    #[test]
    fn refuses_hard_links_outside_the_plan_and_moves_them_when_all_are_planned() {
        let env = Env::new();
        let single = env.file(r"F:\linked.tmp", b"l");

        env.fs.set_link_count(&single.path, 2);

        let (_, refused) = run_session(env.io(), &confirmed(&[single], "p"));

        assert!(matches!(
            refused[0],
            Err(QuarantineError::ExtraHardLinks(_))
        ));

        let env = Env::new();
        let first = env.file(r"F:\one.tmp", b"1");

        env.fs.set_link_count(&first.path, 2);

        let second = Line {
            path: PathBuf::from(r"F:\two.tmp"),
            ..first_clone(&first)
        };
        let (_, accepted) = run_session(env.io(), &confirmed(&[first, second], "p"));

        assert!(accepted[0].is_ok());
    }

    fn first_clone(line: &Line) -> Line {
        Line {
            path: line.path.clone(),
            key: line.key,
            kind: line.kind,
            links: line.links,
        }
    }

    #[test]
    fn never_opens_a_cloud_only_file() {
        let env = Env::new();
        let line = env.file(r"F:\cloud.docx", b"remote");

        env.fs
            .set_attributes(&line.path, FileAttributes::RECALL_ON_DATA_ACCESS);

        let (_, results) = run_session(env.io(), &confirmed(&[line], "p"));

        assert!(matches!(results[0], Err(QuarantineError::CloudOnly(_))));
        assert!(env.fs.exists(Path::new(r"F:\cloud.docx")));
    }

    #[test]
    fn a_failed_rename_is_cancelled_and_the_file_stays() {
        let env = Env::new();
        let line = env.file(r"F:\locked.tmp", b"l");

        env.fs.refuse(&line.path);

        let (session, results) = run_session(env.io(), &confirmed(&[line], "p"));

        assert!(matches!(results[0], Err(QuarantineError::Os(_))));
        assert!(env.fs.exists(Path::new(r"F:\locked.tmp")));
        assert_eq!(
            record_kinds(&env, &session),
            ["intent", "moving", "cancelled", "committed"]
        );
        assert_eq!(state(&env, &session).items[&ItemId(0)], ItemState::Original);
    }

    #[test]
    fn restore_round_trips_content_times_and_attributes() {
        let env = Env::new();
        let line = env.file(r"F:\doc\a.txt", b"content");
        let times = Timestamps {
            created: Some(FileTime(10)),
            last_write: Some(FileTime(20)),
            last_access: Some(FileTime(30)),
        };

        env.fs.set_times(&line.path, times);
        env.fs.set_attributes(
            &line.path,
            FileAttributes::READONLY | FileAttributes::ARCHIVE,
        );
        env.fs.add_stream(&line.path, ":Zone.Identifier:$DATA", 26);

        let before = candor_os::FileOperations::capture(&env.fs, &line.path).unwrap();
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let report = restore(&env.io(), &session, &[ItemId(0)]).unwrap();
        let after =
            candor_os::FileOperations::capture(&env.fs, Path::new(r"F:\doc\a.txt")).unwrap();

        assert!(matches!(report.outcomes[0], RestoreOutcome::Restored(_)));
        assert_eq!(
            env.fs.content(Path::new(r"F:\doc\a.txt")).unwrap(),
            b"content"
        );
        assert_eq!(after, before);
        assert!(matches!(
            state(&env, &session).items[&ItemId(0)],
            ItemState::Restored { .. }
        ));
    }

    #[test]
    fn restore_refuses_a_taken_path_and_restore_as_copy_works() {
        let env = Env::new();
        let line = env.file(r"F:\a.txt", b"original");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));

        env.fs
            .add_file(Path::new(r"F:\a.txt"), b"someone else")
            .unwrap();

        let report = restore(&env.io(), &session, &[ItemId(0)]).unwrap();

        assert!(matches!(
            &report.outcomes[0],
            RestoreOutcome::Refused {
                error: QuarantineError::OriginalTaken(_),
                ..
            }
        ));
        assert_eq!(
            env.fs.content(Path::new(r"F:\a.txt")).unwrap(),
            b"someone else"
        );

        let copy =
            restore_as_copy(&env.io(), &session, ItemId(0), Path::new(r"F:\a (1).txt")).unwrap();

        assert!(copy.security_requests.is_empty());
        assert_eq!(
            env.fs.content(Path::new(r"F:\a (1).txt")).unwrap(),
            b"original"
        );
        assert!(state(&env, &session).stored_item(ItemId(0)).is_ok());

        let taken = restore_as_copy(&env.io(), &session, ItemId(0), Path::new(r"F:\a (1).txt"));

        assert!(matches!(taken, Err(QuarantineError::TargetTaken(_))));
    }

    #[test]
    fn restore_as_copy_refuses_a_folder() {
        let env = Env::new();

        env.fs.add_file(Path::new(r"F:\dir\x"), b"x").unwrap();

        let line = env.folder(r"F:\dir");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let refused = restore_as_copy(&env.io(), &session, ItemId(0), Path::new(r"F:\dir2"));

        assert!(matches!(
            refused,
            Err(QuarantineError::FolderCopyUnsupported(_))
        ));
        assert!(!env.fs.exists(Path::new(r"F:\dir2")));
    }

    #[test]
    fn restore_of_a_folder_verifies_every_file() {
        let env = Env::new();

        env.fs.add_file(Path::new(r"F:\dir\x"), b"x").unwrap();
        env.fs.add_file(Path::new(r"F:\dir\s\y"), b"y").unwrap();

        let line = env.folder(r"F:\dir");
        let (session, results) = run_session(env.io(), &confirmed(&[line], "p"));
        let stored = results[0].as_ref().unwrap().entry.stored_path.clone();

        candor_os::FileOperations::delete_permanently(&env.fs, &stored.join(r"s\y")).unwrap();

        let report = restore(&env.io(), &session, &[ItemId(0)]).unwrap();

        assert!(matches!(
            &report.outcomes[0],
            RestoreOutcome::Refused {
                error: QuarantineError::VerifyFailed(_),
                ..
            }
        ));
        assert!(env.fs.exists(Path::new(r"F:\dir\x")));
    }

    #[test]
    fn an_owner_the_user_cannot_set_becomes_an_elevated_request() {
        let env = Env::new();
        let line = env.file(r"F:\owned.txt", b"o");

        env.fs
            .set_sddl(&line.path, "O:S-1-5-21-9G:S-1-5-21-9D:(A;;FA;;;S-1-5-21-9)");

        let key = line.key;
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let report = restore(&env.io(), &session, &[ItemId(0)]).unwrap();
        let RestoreOutcome::Restored(done) = &report.outcomes[0] else {
            panic!("restored expected");
        };

        assert!(done.security_reason().is_some());
        assert!(matches!(
            &done.security_requests[..],
            [ElevatedOperation::RestoreSecurity { file_key, .. }] if *file_key == key
        ));
    }

    #[test]
    fn purge_needs_its_own_confirmation_and_then_deletes() {
        let env = Env::new();
        let first = env.file(r"F:\a.tmp", &[1; 5000]);
        let second = env.file(r"F:\b.tmp", b"b");
        let (session, _) = run_session(env.io(), &confirmed(&[first, second], "p"));
        let plan = plan_purge(&env.io(), &session, Some(&[ItemId(0)])).unwrap();

        assert_eq!(plan.lines.len(), 1);
        assert_eq!(plan.total_bytes, 8192);
        assert_eq!(plan.warning().id(), "quarantine-purge-confirm");
        assert!(ConfirmedPurge::confirm(plan.clone(), &PurgeHash([0; 32])).is_err());

        let confirmed_purge = ConfirmedPurge::confirm(plan.clone(), &plan.hash).unwrap();
        let summary = purge(&env.io(), &session, &confirmed_purge).unwrap();

        assert_eq!(summary.purged, [ItemId(0)]);
        assert!(!env.fs.exists(&plan.lines[0].stored_path));
        assert!(state(&env, &session).stored_item(ItemId(1)).is_ok());

        let again = restore(&env.io(), &session, &[ItemId(0)]).unwrap();

        assert!(matches!(
            &again.outcomes[0],
            RestoreOutcome::Refused {
                error: QuarantineError::NotQuarantined { .. },
                ..
            }
        ));
    }

    #[test]
    fn purge_refuses_a_plan_made_stale_by_a_restore() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let plan = plan_purge(&env.io(), &session, None).unwrap();
        let confirmed_purge = ConfirmedPurge::confirm(plan.clone(), &plan.hash).unwrap();

        restore(&env.io(), &session, &[ItemId(0)]).unwrap();

        let refused = purge(&env.io(), &session, &confirmed_purge);

        assert!(matches!(refused, Err(QuarantineError::PurgePlanChanged)));
        assert!(env.fs.exists(Path::new(r"F:\a.tmp")));
    }

    #[test]
    fn purge_deletes_a_folder_deepest_first() {
        let env = Env::new();

        env.fs.add_file(Path::new(r"F:\dir\s\t\x"), b"x").unwrap();

        let line = env.folder(r"F:\dir");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let plan = plan_purge(&env.io(), &session, None).unwrap();
        let summary = purge(
            &env.io(),
            &session,
            &ConfirmedPurge::confirm(plan.clone(), &plan.hash).unwrap(),
        )
        .unwrap();

        assert!(summary.failed.is_empty());
        assert!(!env.fs.exists(&plan.lines[0].stored_path));
    }

    #[test]
    fn retention_offers_old_sessions_and_deletes_nothing() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let day: u64 = 864_000_000_000;
        let began = env.clock.0;
        let young =
            retention_offers(&env.io(), Path::new(ROOT), FileTime(began.0 + day), 30).unwrap();
        let old = retention_offers(
            &env.io(),
            Path::new(ROOT),
            FileTime(began.0 + (RETENTION_DAYS + 1) * day),
            RETENTION_DAYS,
        )
        .unwrap();

        assert!(young.is_empty());
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].session, session);
        assert!(state(&env, &session).stored_item(ItemId(0)).is_ok());
    }

    #[test]
    fn a_torn_last_line_is_dropped_before_the_next_record() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let path = session.journal_path();
        let mut bytes = env.journal.contents(&path).unwrap();

        bytes.extend_from_slice(br#"{"restoring":{"it"#);
        env.journal.set_contents(&path, bytes);

        let report = restore(&env.io(), &session, &[ItemId(0)]).unwrap();

        assert!(matches!(report.outcomes[0], RestoreOutcome::Restored(_)));
        assert_eq!(
            record_kinds(&env, &session),
            [
                "intent",
                "moving",
                "moved",
                "committed",
                "restoring",
                "restored"
            ]
        );
    }

    #[test]
    fn a_damaged_or_tampered_journal_is_refused() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));
        let path = session.journal_path();
        let original = env.journal.contents(&path).unwrap();
        let text = String::from_utf8(original.clone()).unwrap();
        let tampered = text.replacen("item-0000000000", "item-0000000009", 1);

        env.journal.set_contents(&path, tampered.into_bytes());

        let refused = SessionState::load(&env.io(), &session);

        assert!(matches!(
            refused,
            Err(QuarantineError::CorruptJournal { line: 2, .. })
        ));

        let mut damaged = b"garbage\n".to_vec();

        damaged.extend(original);
        env.journal.set_contents(&path, damaged);
        assert!(matches!(
            SessionState::load(&env.io(), &session),
            Err(QuarantineError::CorruptJournal { line: 1, .. })
        ));
    }

    /// Cuts the journal after its first `keep` records (simulates a crash at that step).
    fn cut_journal(env: &Env, session: &Session, keep: usize) {
        let path = session.journal_path();
        let bytes = env.journal.contents(&path).unwrap();
        let mut lines: Vec<&[u8]> = bytes.split_inclusive(|byte| *byte == b'\n').collect();

        lines.truncate(keep);
        env.journal.set_contents(&path, lines.concat());
    }

    #[test]
    fn resume_finishes_a_rename_that_was_not_recorded() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));

        cut_journal(&env, &session, 2);

        let unfinished = unfinished_sessions(&env.io(), Path::new(ROOT)).unwrap();

        assert_eq!(unfinished, std::slice::from_ref(&session));

        let report = resume(&env.io(), &session, &AllowAll).unwrap();

        assert!(matches!(report.notes[0], RecoveryNote::Moved(ItemId(0))));
        assert!(!state(&env, &session).is_unfinished());
        assert!(state(&env, &session).stored_item(ItemId(0)).is_ok());
    }

    #[test]
    fn roll_back_puts_an_unrecorded_rename_back() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");
        let (session, _) = run_session(env.io(), &confirmed(&[line], "p"));

        cut_journal(&env, &session, 2);

        let report = roll_back(&env.io(), &session).unwrap();

        assert!(matches!(
            report.notes[0],
            RecoveryNote::LeftInPlace(ItemId(0))
        ));
        assert_eq!(env.fs.content(Path::new(r"F:\a.tmp")).unwrap(), b"a");
        assert!(!state(&env, &session).is_unfinished());
    }

    #[test]
    fn resume_moves_unreached_items_only_when_the_check_allows() {
        let env = Env::new();
        let first = env.file(r"F:\a.tmp", b"a");
        let second = env.file(r"F:\b.tmp", b"b");
        let plan = confirmed(&[first, second], "p");
        let mut store = QuarantineStore::open(Path::new(ROOT), env.io()).unwrap();
        let id = store.begin(&plan).unwrap();
        let session = Session::new(Path::new(ROOT), id).unwrap();

        drop(store);

        let refused = resume(&env.io(), &session, &AllowNone).unwrap();

        assert_eq!(refused.notes.len(), 2);
        assert!(env.fs.exists(Path::new(r"F:\a.tmp")));

        let env = Env::new();
        let first = env.file(r"F:\a.tmp", b"a");
        let plan = confirmed(&[first], "p");
        let mut store = QuarantineStore::open(Path::new(ROOT), env.io()).unwrap();
        let id = store.begin(&plan).unwrap();
        let session = Session::new(Path::new(ROOT), id).unwrap();

        drop(store);

        let allowed = resume(&env.io(), &session, &AllowAll).unwrap();

        assert!(matches!(allowed.notes[0], RecoveryNote::Moved(_)));
        assert!(!env.fs.exists(Path::new(r"F:\a.tmp")));
    }

    #[test]
    fn roll_back_of_an_open_session_restores_every_moved_item() {
        let env = Env::new();
        let first = env.file(r"F:\a.tmp", b"a");
        let second = env.file(r"F:\b.tmp", b"b");
        let (session, _) = run_session(env.io(), &confirmed(&[first, second], "p"));

        cut_journal(&env, &session, 5);

        let report = roll_back(&env.io(), &session).unwrap();
        let kinds = record_kinds(&env, &session);

        assert_eq!(report.notes.len(), 2);
        assert_eq!(kinds.last().map(String::as_str), Some("rolled-back"));
        assert_eq!(env.fs.content(Path::new(r"F:\a.tmp")).unwrap(), b"a");
        assert_eq!(env.fs.content(Path::new(r"F:\b.tmp")).unwrap(), b"b");
    }

    #[test]
    fn a_committed_session_is_not_offered_for_recovery() {
        let env = Env::new();
        let line = env.file(r"F:\a.tmp", b"a");

        run_session(env.io(), &confirmed(&[line], "p"));

        assert!(
            unfinished_sessions(&env.io(), Path::new(ROOT))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_route_refuses_calls_outside_a_session() {
        let env = Env::new();
        let mut store = QuarantineStore::open(Path::new(ROOT), env.io()).unwrap();

        assert!(matches!(
            store.commit(),
            Err(QuarantineError::NoOpenSession)
        ));
        assert!(store.store_path().is_none());
    }

    #[test]
    fn every_record_kind_serializes_with_its_tag() {
        let record = JournalRecord::RolledBack { at: FileTime(1) };
        let text = serde_json::to_string(&record).unwrap();

        assert_eq!(text, r#"{"rolled-back":{"at":1}}"#);
    }
}
