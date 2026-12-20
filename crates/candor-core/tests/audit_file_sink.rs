//! The audit log on disk, in a Sandbox under `CANDOR_TEST_ROOT`: monthly files chained
//! together, the head recovered on open, a torn last line cut off, and `verify` finding an
//! edited, deleted, inserted or reordered record.

#![forbid(unsafe_code)]

#[cfg(test)]
mod audit_file_sink {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, UNIX_EPOCH};

    use candor_core::audit::{
        AuditAction, AuditEvent, AuditHash, AuditOutcome, AuditProblemKind, AuditReceipt,
        AuditRecord, AuditSink, FileAuditSink, verify_dir, verify_dir_against,
    };
    use candor_os::FileTime;
    use candor_testkit::Sandbox;

    /// 2026-11-30T12:00:00Z.
    const NOVEMBER: u64 = 1_796_040_000;
    /// 2026-12-01T12:00:00Z.
    const DECEMBER: u64 = 1_796_126_400;

    fn at(unix_seconds: u64) -> FileTime {
        FileTime::from_system_time(UNIX_EPOCH + Duration::from_secs(unix_seconds)).unwrap()
    }

    fn event(bytes: u64) -> AuditEvent {
        AuditEvent {
            action: AuditAction::Quarantine,
            outcome: AuditOutcome::Done,
            plan_hash: None,
            item: None,
            rule: None,
            path: PathBuf::from(r"D:\CandorTestRoot\item.tmp"),
            file_key: None,
            bytes,
            command: None,
            code: None,
        }
    }

    /// Writes `count` records in November and `count` in December.
    fn write_two_months(dir: &Path, count: u64) -> AuditReceipt {
        let mut sink = FileAuditSink::open(dir).unwrap();
        let mut last: Option<AuditReceipt> = None;

        for index in 0..count {
            last = Some(sink.append(event(index), at(NOVEMBER + index)).unwrap());
        }
        for index in 0..count {
            last = Some(
                sink.append(event(100 + index), at(DECEMBER + index))
                    .unwrap(),
            );
        }

        last.unwrap()
    }

    fn file(dir: &Path, month: &str) -> PathBuf {
        dir.join(format!("audit-2026-{month}.jsonl"))
    }

    fn lines(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn write_lines(path: &Path, lines: &[String]) {
        let mut text: String = lines.join("\n");

        text.push('\n');
        std::fs::write(path, text).unwrap();
    }

    fn kinds(dir: &Path) -> Vec<AuditProblemKind> {
        verify_dir(dir)
            .unwrap()
            .problems
            .into_iter()
            .map(|problem| problem.kind)
            .collect()
    }

    #[test]
    fn audit_chain_continues_across_monthly_files_and_verifies() {
        let sandbox = Sandbox::new("audit-chain").unwrap();
        let dir = sandbox.path().join("audit");
        let head = write_two_months(&dir, 3);
        let november = lines(&file(&dir, "11"));
        let december = lines(&file(&dir, "12"));
        let first_of_december: AuditRecord = serde_json::from_str(&december[0]).unwrap();
        let report = verify_dir(&dir).unwrap();

        assert_eq!(november.len(), 3);
        assert_eq!(december.len(), 3);
        assert_eq!(first_of_december.seq, 4);
        assert_eq!(
            first_of_december.prev_hash,
            AuditHash::of_line(november[2].as_bytes())
        );
        assert!(report.is_intact(), "{:?}", report.problems);
        assert_eq!(report.records, 6);
        assert_eq!(report.head, Some(head));
        assert!(verify_dir_against(&dir, Some(head)).unwrap().is_intact());
    }

    #[test]
    fn audit_reopen_recovers_the_head_and_keeps_chaining() {
        let sandbox = Sandbox::new("audit-reopen").unwrap();
        let dir = sandbox.path().join("audit");
        let head = write_two_months(&dir, 2);
        let mut reopened = FileAuditSink::open(&dir).unwrap();
        let next = reopened.append(event(7), at(DECEMBER + 60)).unwrap();

        assert_eq!(reopened.recovered_torn_bytes(), 0);
        assert_eq!(next.seq, head.seq + 1);
        assert!(verify_dir(&dir).unwrap().is_intact());
    }

    #[test]
    fn audit_clock_set_back_never_writes_into_an_older_file() {
        let sandbox = Sandbox::new("audit-clock-back").unwrap();
        let dir = sandbox.path().join("audit");
        let mut sink = FileAuditSink::open(&dir).unwrap();

        sink.append(event(1), at(DECEMBER)).unwrap();
        sink.append(event(2), at(NOVEMBER)).unwrap();

        assert!(!file(&dir, "11").exists());
        assert_eq!(lines(&file(&dir, "12")).len(), 2);
        assert!(verify_dir(&dir).unwrap().is_intact());
    }

    #[test]
    fn audit_verify_finds_an_edited_record() {
        let sandbox = Sandbox::new("audit-edited").unwrap();
        let dir = sandbox.path().join("audit");
        write_two_months(&dir, 3);
        let path = file(&dir, "11");
        let mut edited = lines(&path);

        edited[1] = edited[1].replace("\"bytes\":1", "\"bytes\":999");
        write_lines(&path, &edited);

        assert_eq!(kinds(&dir), vec![AuditProblemKind::HashMismatch { seq: 3 }]);
    }

    #[test]
    fn audit_verify_finds_a_deleted_record() {
        let sandbox = Sandbox::new("audit-deleted").unwrap();
        let dir = sandbox.path().join("audit");
        write_two_months(&dir, 3);
        let path = file(&dir, "11");
        let mut remaining = lines(&path);

        remaining.remove(1);
        write_lines(&path, &remaining);

        assert_eq!(
            kinds(&dir),
            vec![AuditProblemKind::SequenceBreak {
                expected: 2,
                found: 3,
            }]
        );
    }

    #[test]
    fn audit_verify_finds_reordered_and_inserted_records() {
        let sandbox = Sandbox::new("audit-reordered").unwrap();
        let dir = sandbox.path().join("audit");
        write_two_months(&dir, 3);
        let path = file(&dir, "12");
        let mut reordered = lines(&path);

        reordered.swap(0, 1);
        write_lines(&path, &reordered);
        let found_after_swap = kinds(&dir);
        let mut inserted = lines(&file(&dir, "11"));
        let copy = inserted[0].clone();

        inserted.insert(1, copy);
        write_lines(&file(&dir, "11"), &inserted);

        assert!(!found_after_swap.is_empty());
        assert!(matches!(
            found_after_swap[0],
            AuditProblemKind::SequenceBreak {
                expected: 4,
                found: 5,
            }
        ));
        assert!(kinds(&dir).contains(&AuditProblemKind::SequenceBreak {
            expected: 2,
            found: 1,
        }));
    }

    #[test]
    fn audit_verify_finds_a_removed_end_only_against_the_known_head() {
        let sandbox = Sandbox::new("audit-head").unwrap();
        let dir = sandbox.path().join("audit");
        let head = write_two_months(&dir, 2);
        let path = file(&dir, "12");
        let mut shortened = lines(&path);

        shortened.pop();
        write_lines(&path, &shortened);
        let against_head = verify_dir_against(&dir, Some(head)).unwrap();

        assert!(verify_dir(&dir).unwrap().is_intact());
        assert_eq!(
            against_head.problems[0].kind,
            AuditProblemKind::HeadMismatch
        );
    }

    #[test]
    fn audit_torn_last_line_is_reported_then_cut_on_open() {
        let sandbox = Sandbox::new("audit-torn").unwrap();
        let dir = sandbox.path().join("audit");
        let head = write_two_months(&dir, 2);
        let path = file(&dir, "12");
        let mut bytes = std::fs::read(&path).unwrap();

        bytes.extend_from_slice(b"{\"seq\":5,\"ti");
        std::fs::write(&path, &bytes).unwrap();
        let torn = kinds(&dir);
        let mut reopened = FileAuditSink::open(&dir).unwrap();
        let next = reopened.append(event(9), at(DECEMBER + 99)).unwrap();

        assert_eq!(torn, vec![AuditProblemKind::TornLastLine]);
        assert_eq!(reopened.recovered_torn_bytes(), 12);
        assert_eq!(next.seq, head.seq + 1);
        assert!(verify_dir(&dir).unwrap().is_intact());
    }

    #[test]
    fn audit_missing_folder_is_an_empty_intact_log() {
        let sandbox = Sandbox::new("audit-missing").unwrap();
        let report = verify_dir(&sandbox.path().join("never-created")).unwrap();

        assert!(report.is_intact());
        assert_eq!(report.records, 0);
        assert_eq!(report.head, None);
    }
}
