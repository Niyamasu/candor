//! Phase 4 recovery flow (part H.2.1, H.2.6, H.2.7): Recycle Bin candidates, the confirmed
//! plan, restore with its destination refusals and collision suffixes, the report, audit and
//! history records, and the measurement harness. Every file lives in a sandbox under
//! `CANDOR_TEST_ROOT`; the source volume is a fake identity, never a real drive.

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

use candor_core::audit::{AuditAction, AuditOutcome, AuditSink, MemoryAuditSink};
use candor_core::cleaning::PlanHash;
use candor_core::history::HistoryKind;
use candor_core::recovery::harness::{
    ReportedOutcome, TruthExpectation, is_expected, measure, metrics_json, parse_truth,
    write_metrics,
};
use candor_core::recovery::plan::{
    ConfirmedRecoveryPlan, PlanTarget, RecoveryPlan, RecoveryPlanId, SourceBinding,
    recovery_plan_hash,
};
use candor_core::recovery::recycle::recycle_candidates;
use candor_core::recovery::report::{
    HistoryInputs, RecoveryRun, append_audit, audit_events, history_record, to_json, to_markdown,
};
use candor_core::recovery::restore::{
    ItemOutcome, RestoreServices, ShadowAccess, SkipReason, restore,
};
use candor_core::recovery::{
    CandidateData, CandidateId, CandidateNote, Condition, DataPiece, PathState, RecoveredTimes,
    RecoveryCandidate, RecoveryError, RecoverySource, UnrecoverableReason, Verification,
};
use candor_core::report::{MessageFormatter, ReportError};
use candor_fs_parsers::carve::CarveFormat;
use candor_os::{
    ByteExtent, CancelToken, FileTime, MemorySource, Message, RecycleBinEntry, RecycleBinFolder,
    RecycleBinReader, RecycleDataKind, RecycleFolderAccess, ShadowCopy, ShadowCopySource,
    VolumeIdentity, WideText,
};
use candor_testkit::Sandbox;
use candor_testkit::fakes::{
    FakeContent, FakeRecycleBinReader, FakeShadowCopies, FakeVolumeIdentity, SandboxFileReader,
    SandboxRecoveredFiles,
};
use candor_testkit::images::{ExpectedOutcome, GroundTruth, Scenario, TruthFile, sha256_hex};

/// Formats a message as its id and arguments.
struct IdFormatter;

impl MessageFormatter for IdFormatter {
    fn format(&self, message: &Message) -> Result<String, ReportError> {
        let args: Vec<String> = message
            .args()
            .iter()
            .map(|(name, value)| format!("{name}={value:?}"))
            .collect();

        Ok(format!("[{} {}]", message.id(), args.join(" ")))
    }
}

fn identity(guid: &str, disks: &[u32]) -> VolumeIdentity {
    VolumeIdentity {
        volume_guid_path: WideText::from_str_units(guid),
        disk_numbers: disks.to_vec(),
    }
}

fn source_identity() -> VolumeIdentity {
    identity(r"\\?\Volume{source}\", &[1])
}

fn v2_record(path: &str, size: u64) -> Vec<u8> {
    let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(&2_u64.to_le_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&0x01DA_0102_0304_0506_u64.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(units.len()).unwrap().to_le_bytes());
    bytes.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
    bytes
}

fn bin_entry(sid: &str, original: &str, data: Option<&str>, size: u64) -> RecycleBinEntry {
    RecycleBinEntry {
        drive_root: PathBuf::from("S:\\"),
        sid: WideText::from_str_units(sid),
        info_path: PathBuf::from(format!("S:\\$Recycle.Bin\\{sid}\\$I{size}.txt")),
        info_bytes: v2_record(original, size),
        data_path: data.map(PathBuf::from),
        data_kind: data.map(|_| RecycleDataKind::File),
    }
}

/// A sandbox, a probe putting the sandbox on another disk, and the destination folder.
struct Setup {
    sandbox: Arc<Sandbox>,
    probe: FakeVolumeIdentity,
    folder: PathBuf,
}

fn setup(name: &str) -> Setup {
    let sandbox = Arc::new(Sandbox::new(name).unwrap());
    let mut probe = FakeVolumeIdentity::new();
    probe
        .add_prefix("S:\\", source_identity())
        .add_prefix(sandbox.path(), identity(r"\\?\Volume{dest}\", &[2]));
    let folder = sandbox.path().join("out");

    Setup {
        sandbox,
        probe,
        folder,
    }
}

fn plan_for(folder: &Path, candidates: &[RecoveryCandidate]) -> RecoveryPlan {
    RecoveryPlan::build(
        PlanTarget {
            id: RecoveryPlanId("recovery-1".to_owned()),
            source: SourceBinding {
                key: WideText::from_str_units("S:\\"),
                image: None,
            },
            source_label: WideText::from_str_units("S:"),
            destination_folder: folder.to_path_buf(),
        },
        candidates,
    )
}

fn confirm_all(plan: RecoveryPlan) -> ConfirmedRecoveryPlan {
    let hash = recovery_plan_hash(&plan).unwrap();
    let ids: Vec<CandidateId> = plan.items.iter().map(|item| item.candidate).collect();

    ConfirmedRecoveryPlan::confirm(plan, &hash, &ids).unwrap()
}

/// Two `$I`/`$R` pairs, one orphan, one readable other-user entry and one folder needing admin.
fn bin_with_content() -> (FakeRecycleBinReader, FakeContent) {
    let mut bin = FakeRecycleBinReader::new();
    bin.add_entry(bin_entry(
        "S-1-5-21-1",
        r"S:\docs\a.txt",
        Some(r"S:\$R\a"),
        5,
    ))
    .add_entry(bin_entry(
        "S-1-5-21-1",
        r"S:\docs\b.txt",
        Some(r"S:\$R\b"),
        3,
    ))
    .add_entry(bin_entry("S-1-5-21-1", r"S:\docs\orphan.txt", None, 9))
    .add_entry(bin_entry(
        "S-1-5-21-2",
        r"S:\other\c.txt",
        Some(r"S:\$R\c"),
        2,
    ))
    .add_folder(RecycleBinFolder {
        drive_root: PathBuf::from("S:\\"),
        sid: WideText::from_str_units("S-1-5-21-9"),
        is_current_user: false,
        access: RecycleFolderAccess::NeedsElevation,
    });
    let mut content = FakeContent::new();
    content
        .add(r"S:\$R\a", b"alpha".to_vec())
        .add(r"S:\$R\b", b"bet".to_vec())
        .add(r"S:\$R\c", b"ce".to_vec());

    (bin, content)
}

fn listed_candidates(bin: &FakeRecycleBinReader) -> candor_core::recovery::recycle::RecycleScan {
    recycle_candidates(&bin.list(&CancelToken::new()).unwrap())
}

#[test]
fn orphan_and_other_sid_cases_are_reported() {
    let (bin, _content) = bin_with_content();

    let scan = listed_candidates(&bin);
    let orphan = &scan.candidates[2];

    assert_eq!(scan.candidates.len(), 4);
    assert_eq!(orphan.notes, vec![CandidateNote::OrphanInfoRecord]);
    assert_eq!(
        orphan.condition,
        Condition::Unrecoverable {
            reason: UnrecoverableReason::NoRunlist
        }
    );
    assert_eq!(
        scan.candidates[3].path,
        Some(WideText::from_str_units(r"S:\other\c.txt"))
    );
    assert_eq!(scan.limitations.len(), 1);
    assert_eq!(
        scan.limitations[0].what().id(),
        "recovery-limit-recycle-other-user"
    );
}

#[test]
fn recycle_bin_files_restore_byte_exact_with_report_audit_and_history() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-recycle");
    let (bin, content) = bin_with_content();
    let scan = listed_candidates(&bin);
    let plan = confirm_all(plan_for(&folder, &scan.candidates));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: None,
        shadow: None,
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();

    assert_eq!(plan.plan().items.len(), 3, "the orphan is not restorable");
    assert_eq!(summary.files_written, 3);
    assert_eq!(summary.bytes_written, 10);
    assert_eq!(
        std::fs::read(folder.join("docs").join("a.txt")).unwrap(),
        b"alpha"
    );
    let ItemOutcome::Written { sha256, .. } = &summary.results[0].outcome else {
        panic!("{:?}", summary.results[0]);
    };
    assert_eq!(*sha256, sha256_hex(b"alpha"));

    let mut sink = MemoryAuditSink::default();
    let head = append_audit(&mut sink, &plan, &summary, FileTime(7)).unwrap();
    let events = audit_events(&plan, &summary);
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .all(|event| event.action == AuditAction::RecoverFile
                && event.outcome == AuditOutcome::Done
                && event.plan_hash == Some(plan.hash()))
    );
    assert_eq!(sink.head(), head);

    let run = RecoveryRun {
        plan: &plan,
        summary: &summary,
        limitations: &scan.limitations,
        audit_head: head,
    };
    let json: serde_json::Value = serde_json::from_str(&to_json(&run).unwrap()).unwrap();
    assert_eq!(json["report_kind"], "file-recovery");
    assert_eq!(json["items"].as_array().unwrap().len(), 3);
    assert_eq!(json["totals"]["bytes_written"], 10);
    let markdown = to_markdown(&run, &IdFormatter).unwrap();
    assert!(markdown.contains("recovery-report-title"));
    assert!(markdown.contains("recovery-limit-recycle-other-user"));
    assert_eq!(markdown.matches("recovery-report-outcome").count(), 3);

    let record = history_record(
        &run,
        HistoryInputs {
            started_at: FileTime(1),
            finished_at: FileTime(2),
            measurements: Vec::new(),
            report_paths: vec![folder.join("report.json")],
        },
    );
    assert_eq!(record.kind, HistoryKind::FileRecovery);
    assert_eq!(record.items_done, 3);
    assert_eq!(record.plan_hash, Some(plan.hash()));
    assert_eq!(record.audit_head, head.map(|receipt| receipt.hash));
}

fn refused_setup(name: &str, destination: VolumeIdentity) -> (Setup, ConfirmedRecoveryPlan) {
    let sandbox = Arc::new(Sandbox::new(name).unwrap());
    let mut probe = FakeVolumeIdentity::new();
    probe.add_prefix(sandbox.path(), destination);
    let folder = sandbox.path().join("out");
    let (bin, _content) = bin_with_content();
    let plan = confirm_all(plan_for(&folder, &listed_candidates(&bin).candidates));

    (
        Setup {
            sandbox,
            probe,
            folder,
        },
        plan,
    )
}

fn assert_refused(setup: &Setup, plan: &ConfirmedRecoveryPlan, expect_volume: bool) {
    let (_bin, content) = bin_with_content();
    let writer = SandboxRecoveredFiles::new(Arc::clone(&setup.sandbox));
    let mut services = RestoreServices {
        probe: &setup.probe,
        writer: &writer,
        content: &content,
        blocks: None,
        shadow: None,
        recorder: None,
    };

    let error = restore(plan, &source_identity(), &mut services, &CancelToken::new()).unwrap_err();

    if expect_volume {
        assert!(
            matches!(error, RecoveryError::DestinationOnSourceVolume),
            "{error:?}"
        );
    } else {
        assert!(
            matches!(error, RecoveryError::DestinationOnSourceDisk),
            "{error:?}"
        );
    }
    assert!(writer.created().is_empty());
    assert!(
        !setup.folder.exists(),
        "the destination folder was not created"
    );
    assert_eq!(std::fs::read_dir(setup.sandbox.path()).unwrap().count(), 0);
}

#[test]
fn destination_on_the_source_volume_is_refused_and_nothing_is_written() {
    let (setup, plan) = refused_setup(
        "p4-flow-same-volume",
        identity(r"\\?\VOLUME{SOURCE}\", &[1]),
    );

    assert_refused(&setup, &plan, true);
}

#[test]
fn destination_on_another_partition_of_the_source_disk_is_refused() {
    let (setup, plan) = refused_setup(
        "p4-flow-same-disk",
        identity(r"\\?\Volume{other}\", &[3, 1]),
    );

    assert_refused(&setup, &plan, false);
}

#[test]
fn junction_inside_the_destination_to_the_source_volume_is_refused_per_item() {
    let Setup {
        sandbox,
        mut probe,
        folder,
    } = setup("p4-flow-junction");
    probe.add_redirect(folder.join("docs"), "S:\\redirected");
    let (bin, content) = bin_with_content();
    let plan = confirm_all(plan_for(&folder, &listed_candidates(&bin).candidates));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: None,
        shadow: None,
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();

    for result in &summary.results[..2] {
        let ItemOutcome::Failed {
            error,
            path,
            bytes_written,
        } = &result.outcome
        else {
            panic!("{result:?}");
        };
        assert_eq!(error.id(), "recovery-error-destination-same-volume");
        assert_eq!((path, *bytes_written), (&None, 0));
    }
    assert!(
        !folder.join("docs").exists(),
        "the refused folder was never created"
    );
    assert!(matches!(
        summary.results[2].outcome,
        ItemOutcome::Written { .. }
    ));
    assert_eq!(writer.created().len(), 1);
}

#[test]
fn collisions_get_numbered_suffixes_and_nothing_is_overwritten() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-collision");
    let docs = folder.join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("a.txt"), b"keep me").unwrap();
    std::fs::write(docs.join("a (2).txt"), b"keep me too").unwrap();
    let (bin, content) = bin_with_content();
    let plan = confirm_all(plan_for(&folder, &listed_candidates(&bin).candidates));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: None,
        shadow: None,
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();

    let ItemOutcome::Written { path, .. } = &summary.results[0].outcome else {
        panic!("{:?}", summary.results[0]);
    };
    assert_eq!(path, &docs.join("a (3).txt"));
    assert_eq!(std::fs::read(docs.join("a.txt")).unwrap(), b"keep me");
    assert_eq!(
        std::fs::read(docs.join("a (2).txt")).unwrap(),
        b"keep me too"
    );
    assert_eq!(std::fs::read(docs.join("a (3).txt")).unwrap(), b"alpha");
}

#[test]
fn plan_hash_mismatch_unknown_ids_and_empty_selection_are_refused() {
    let (bin, _content) = bin_with_content();
    let candidates = listed_candidates(&bin).candidates;
    let plan = plan_for(Path::new("E:\\out"), &candidates);
    let hash = recovery_plan_hash(&plan).unwrap();
    let mut changed = plan.clone();
    changed.items[0].destination = PathBuf::from("E:\\elsewhere\\a.txt");

    let mismatch = ConfirmedRecoveryPlan::confirm(changed, &hash, &[CandidateId(0)]);
    let wrong_hash =
        ConfirmedRecoveryPlan::confirm(plan.clone(), &PlanHash([0; 32]), &[CandidateId(0)]);
    let unknown = ConfirmedRecoveryPlan::confirm(plan.clone(), &hash, &[CandidateId(2)]);
    let empty = ConfirmedRecoveryPlan::confirm(plan.clone(), &hash, &[]);
    let good = ConfirmedRecoveryPlan::confirm(plan, &hash, &[CandidateId(1)]).unwrap();

    assert!(matches!(mismatch, Err(RecoveryError::PlanHashMismatch)));
    assert!(matches!(wrong_hash, Err(RecoveryError::PlanHashMismatch)));
    assert!(
        matches!(unknown, Err(RecoveryError::UnknownCandidate(2))),
        "the orphan is not in the plan"
    );
    assert!(matches!(empty, Err(RecoveryError::NothingConfirmed)));
    assert_eq!(good.selected_items().count(), 1);
}

#[test]
fn plan_hash_is_stable_and_covers_every_field() {
    let (bin, _content) = bin_with_content();
    let candidates = listed_candidates(&bin).candidates;
    let plan = plan_for(Path::new("E:\\out"), &candidates);
    let mut resized = plan.clone();
    resized.items[1].size += 1;

    assert_eq!(
        recovery_plan_hash(&plan).unwrap(),
        recovery_plan_hash(&plan.clone()).unwrap()
    );
    assert_ne!(
        recovery_plan_hash(&plan).unwrap(),
        recovery_plan_hash(&resized).unwrap()
    );
}

fn pieces_candidate(id: u32, name: &str, pieces: Vec<DataPiece>, size: u64) -> RecoveryCandidate {
    RecoveryCandidate {
        id: CandidateId(id),
        source: RecoverySource::FileSystemEntry {
            file_system: candor_core::recovery::FsKind::Fat32,
        },
        name: Some(WideText::from_str_units(name)),
        path: Some(WideText::from_str_units(&format!("\\dir\\{name}"))),
        path_state: PathState::Full,
        size,
        times: RecoveredTimes::default(),
        name_times: None,
        data: CandidateData::Pieces { pieces },
        condition: Condition::Intact,
        verification: Verification::NotCheckable,
        notes: Vec::new(),
    }
}

#[test]
fn pieces_stream_from_the_block_source_and_cancel_skips_items() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-pieces");
    let image: Vec<u8> = (0..=255_u8).cycle().take(8192).collect();
    let mut source = MemorySource::new(image.clone());
    let candidate = pieces_candidate(
        0,
        "p.bin",
        vec![
            DataPiece::Stored {
                extent: ByteExtent::new(512, 100),
            },
            DataPiece::Zeroes { length: 4 },
            DataPiece::Stored {
                extent: ByteExtent::new(4096, 50),
            },
        ],
        154,
    );
    let mut expected: Vec<u8> = image[512..612].to_vec();
    expected.extend_from_slice(&[0; 4]);
    expected.extend_from_slice(&image[4096..4146]);
    let plan = confirm_all(plan_for(&folder, std::slice::from_ref(&candidate)));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let content = FakeContent::new();
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: Some(&mut source),
        shadow: None,
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();
    let cancel = CancelToken::new();
    cancel.cancel();
    let cancelled = restore(&plan, &source_identity(), &mut services, &cancel).unwrap();

    assert_eq!(
        std::fs::read(folder.join("dir").join("p.bin")).unwrap(),
        expected
    );
    let ItemOutcome::Written { sha256, bytes, .. } = &summary.results[0].outcome else {
        panic!("{:?}", summary.results[0]);
    };
    assert_eq!(
        (sha256.as_str(), *bytes),
        (sha256_hex(&expected).as_str(), 154)
    );
    assert_eq!(
        cancelled.results[0].outcome,
        ItemOutcome::Skipped {
            reason: SkipReason::Cancelled
        }
    );
    assert_eq!(writer.created().len(), 1);
}

#[test]
fn pieces_shorter_than_the_size_fail_the_item_instead_of_reporting_it_written() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-cut-short");
    let mut source = MemorySource::new(vec![9; 4096]);
    let candidate = pieces_candidate(
        0,
        "short.bin",
        vec![DataPiece::Stored {
            extent: ByteExtent::new(0, 100),
        }],
        300,
    );
    let plan = confirm_all(plan_for(&folder, std::slice::from_ref(&candidate)));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let content = FakeContent::new();
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: Some(&mut source),
        shadow: None,
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();

    let ItemOutcome::Failed {
        error,
        bytes_written,
        path,
    } = &summary.results[0].outcome
    else {
        panic!("{:?}", summary.results[0]);
    };
    assert_eq!(error.id(), "recovery-error-content-cut-short");
    assert_eq!(*bytes_written, 100);
    assert!(path.is_some(), "the partial file is reported");
    assert_eq!(summary.files_written, 0);
}

#[test]
fn every_item_is_recorded_before_the_next_and_a_record_failure_halts() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-recorder");
    let mut source = MemorySource::new(vec![5; 4096]);
    let candidates: Vec<RecoveryCandidate> = (0..3)
        .map(|id| {
            pieces_candidate(
                id,
                &format!("r{id}.bin"),
                vec![DataPiece::Stored {
                    extent: ByteExtent::new(512 * u64::from(id), 10),
                }],
                10,
            )
        })
        .collect();
    let plan = confirm_all(plan_for(&folder, &candidates));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let content = FakeContent::new();
    let mut recorded: Vec<u32> = Vec::new();
    let mut recorder = |item: &candor_core::recovery::plan::RecoveryPlanItem,
                        _result: &candor_core::recovery::restore::ItemResult|
     -> Result<(), RecoveryError> {
        recorded.push(item.candidate.0);
        let is_second = item.candidate.0 == 1;

        if is_second {
            Err(RecoveryError::Cancelled)
        } else {
            Ok(())
        }
    };
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: Some(&mut source),
        shadow: None,
        recorder: Some(&mut recorder),
    };

    let error = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap_err();

    assert!(matches!(error, RecoveryError::Cancelled), "{error:?}");
    assert_eq!(recorded, vec![0, 1], "the third item never started");
    assert_eq!(writer.created().len(), 2);
}

#[test]
fn failed_write_reports_the_partial_file_and_its_bytes() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-full-disk");
    let (bin, content) = bin_with_content();
    let plan = confirm_all(plan_for(&folder, &listed_candidates(&bin).candidates[..1]));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox)).failing_after(3);
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &content,
        blocks: None,
        shadow: None,
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();

    let ItemOutcome::Failed {
        path,
        bytes_written,
        ..
    } = &summary.results[0].outcome
    else {
        panic!("{:?}", summary.results[0]);
    };
    assert_eq!(
        path.as_deref(),
        Some(folder.join("docs").join("a.txt").as_path())
    );
    assert_eq!(
        *bytes_written, 0,
        "the single 5-byte chunk was refused whole"
    );
    assert_eq!(summary.files_written, 0);
}

#[test]
fn shadow_copy_files_are_copied_out_and_hashed() {
    let Setup {
        sandbox,
        probe,
        folder,
    } = setup("p4-flow-shadow");
    let device = WideText::from_str_units(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3");
    let relative = WideText::from_str_units(r"docs\old.txt");
    let mut shadows = FakeShadowCopies::new(Arc::clone(&sandbox));
    shadows
        .add_copy(ShadowCopy {
            id: WideText::from_str_units("{shadow-3}"),
            device: device.clone(),
            original_volume: WideText::from_str_units(r"\\?\Volume{source}\"),
            created_at: FileTime(5),
        })
        .add_file(&device, &relative, b"earlier version".to_vec());
    let copies = shadows.list(&CancelToken::new()).unwrap();
    let candidate = RecoveryCandidate {
        source: RecoverySource::ShadowCopy,
        data: CandidateData::ShadowCopyFile {
            shadow_device: device,
            relative_path: relative,
        },
        ..pieces_candidate(0, "old.txt", Vec::new(), 15)
    };
    let plan = confirm_all(plan_for(&folder, &[candidate]));
    let writer = SandboxRecoveredFiles::new(Arc::clone(&sandbox));
    let reader = SandboxFileReader::new(Arc::clone(&sandbox));
    let mut services = RestoreServices {
        probe: &probe,
        writer: &writer,
        content: &reader,
        blocks: None,
        shadow: Some(ShadowAccess {
            source: &shadows,
            copies: &copies,
        }),
        recorder: None,
    };

    let summary = restore(
        &plan,
        &source_identity(),
        &mut services,
        &CancelToken::new(),
    )
    .unwrap();

    let ItemOutcome::Written { sha256, bytes, .. } = &summary.results[0].outcome else {
        panic!("{:?}", summary.results[0]);
    };
    assert_eq!(
        (sha256.clone(), *bytes),
        (sha256_hex(b"earlier version"), 15)
    );
}

fn truth_file(
    path: &str,
    original: &[u8],
    offset: u64,
    scenario: Scenario,
    expected: ExpectedOutcome,
    deleted: bool,
) -> TruthFile {
    TruthFile {
        path: path.to_owned(),
        size: u64::try_from(original.len()).unwrap(),
        sha256: sha256_hex(original),
        extents: vec![ByteExtent::new(offset, 10)],
        scenario,
        expected,
        deleted,
    }
}

/// The testkit manifest type, serialized, is what the harness reads.
fn hand_made_truth() -> GroundTruth {
    GroundTruth {
        image: "hand-made".to_owned(),
        file_system: "fat32".to_owned(),
        synthetic: true,
        files: vec![
            truth_file(
                "dir/a.txt",
                b"aaaaaaaaaa",
                1000,
                Scenario::S2,
                ExpectedOutcome::Intact,
                true,
            ),
            truth_file(
                "dir/b.txt",
                b"bbbbbbbbbb",
                2000,
                Scenario::S4,
                ExpectedOutcome::PartiallyOverwritten,
                true,
            ),
            truth_file(
                "dir/c.txt",
                b"cccccccccc",
                3000,
                Scenario::S5,
                ExpectedOutcome::Unrecoverable,
                true,
            ),
            truth_file(
                "dir/d.jpg",
                b"dddddddddd",
                4000,
                Scenario::S6,
                ExpectedOutcome::CarvingOnly,
                true,
            ),
            truth_file(
                "dir/e.txt",
                b"eeeeeeeeee",
                7000,
                Scenario::S1,
                ExpectedOutcome::Intact,
                true,
            ),
            truth_file(
                "live.txt",
                b"llllllllll",
                5000,
                Scenario::S2,
                ExpectedOutcome::Intact,
                false,
            ),
        ],
    }
}

fn hand_made_image() -> Vec<u8> {
    let mut image = vec![0_u8; 8192];
    image[1000..1010].copy_from_slice(b"aaaaaaaaaa");
    image[2000..2010].copy_from_slice(b"bbbbbXXXXX");
    image[4000..4010].copy_from_slice(b"dddddddddd");
    image[5000..5010].copy_from_slice(b"llllllllll");
    image[6000..6010].copy_from_slice(b"zzzzzzzzzz");
    image
}

fn stored(offset: u64) -> Vec<DataPiece> {
    vec![DataPiece::Stored {
        extent: ByteExtent::new(offset, 10),
    }]
}

fn carved(id: u32, format: CarveFormat, offset: u64) -> RecoveryCandidate {
    RecoveryCandidate {
        source: RecoverySource::Carved { format },
        name: None,
        path: None,
        path_state: PathState::Unknown,
        verification: Verification::StructureValid,
        ..pieces_candidate(id, "unused", stored(offset), 10)
    }
}

fn hand_made_scan() -> Vec<RecoveryCandidate> {
    let mut a = pieces_candidate(0, "a.txt", stored(1000), 10);
    a.path = Some(WideText::from_str_units(r"\dir\a.txt"));
    let mut b = pieces_candidate(1, "b.txt", stored(2000), 10);
    b.path = None;
    b.path_state = PathState::Orphaned;
    b.condition = Condition::PartiallyOverwritten {
        reason: candor_core::recovery::PartialReason::SomeExtentsReused,
    };
    let mut c = pieces_candidate(2, "c.txt", stored(3000), 10);
    c.condition = Condition::Unrecoverable {
        reason: UnrecoverableReason::LikelyTrimmed,
    };
    let mut live = pieces_candidate(5, "live.txt", Vec::new(), 10);
    live.path = Some(WideText::from_str_units(r"\live.txt"));
    live.data = CandidateData::Resident {
        bytes: b"llllllllll".to_vec(),
    };

    vec![
        a,
        b,
        c,
        carved(3, CarveFormat::Jpeg, 4000),
        carved(4, CarveFormat::Png, 6000),
        live,
        carved(6, CarveFormat::Jpeg, 1000),
    ]
}

#[test]
fn harness_measures_a_hand_made_scan_against_its_truth() {
    let truth_json = serde_json::to_string(&hand_made_truth()).unwrap();
    let truth = parse_truth(&truth_json).unwrap();
    let mut source = MemorySource::new(hand_made_image());

    let metrics = measure(&truth, &hand_made_scan(), &mut source, &CancelToken::new()).unwrap();

    assert_eq!(metrics.deleted, 5);
    assert_eq!(metrics.found, 4);
    assert_eq!(metrics.byte_exact, 2, "a.txt and the carved d.jpg");
    assert_eq!(
        metrics.carved_byte_exact, 2,
        "a.txt's carved duplicate and d.jpg, measured apart from the reported match"
    );
    assert_eq!(metrics.names_recovered, 3);
    assert_eq!(metrics.full_paths_recovered, 2);
    assert_eq!(metrics.condition_correct, 4);
    assert_eq!(metrics.false_positives, 1, "the carved PNG at 6000");
    assert_eq!(metrics.live_file_hits, 1);
    let cells: Vec<(TruthExpectation, ReportedOutcome, u64)> = metrics
        .confusion
        .iter()
        .map(|cell| (cell.expected, cell.reported, cell.count))
        .collect();
    assert_eq!(
        cells,
        vec![
            (TruthExpectation::Intact, ReportedOutcome::NotFound, 1),
            (TruthExpectation::Intact, ReportedOutcome::Intact, 1),
            (
                TruthExpectation::PartiallyOverwritten,
                ReportedOutcome::PartiallyOverwritten,
                1
            ),
            (
                TruthExpectation::Unrecoverable,
                ReportedOutcome::Unrecoverable,
                1
            ),
            (TruthExpectation::CarvingOnly, ReportedOutcome::Carved, 1),
        ]
    );
    assert!(is_expected(
        TruthExpectation::NotInRecycleBin,
        ReportedOutcome::NotFound
    ));
    assert!(!is_expected(
        TruthExpectation::Intact,
        ReportedOutcome::Carved
    ));
}

#[test]
fn harness_writes_recovery_metrics_json() {
    let sandbox = Sandbox::new("p4-flow-metrics").unwrap();
    let truth = parse_truth(&serde_json::to_string(&hand_made_truth()).unwrap()).unwrap();
    let mut source = MemorySource::new(hand_made_image());
    let metrics = measure(&truth, &hand_made_scan(), &mut source, &CancelToken::new()).unwrap();

    write_metrics(sandbox.path(), std::slice::from_ref(&metrics)).unwrap();

    let written = std::fs::read_to_string(sandbox.path().join("recovery-metrics.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(written, metrics_json(&[metrics]).unwrap());
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["images"][0]["found"], 4);
}

#[test]
fn testkit_truth_json_parses_as_the_harness_type() {
    let truth = hand_made_truth();

    let parsed = parse_truth(&serde_json::to_string(&truth).unwrap()).unwrap();

    assert_eq!(parsed.files.len(), truth.files.len());
    assert_eq!(parsed.files[3].expected, TruthExpectation::CarvingOnly);
    assert_eq!(parsed.files[1].extents, truth.files[1].extents);
    assert!(
        parse_truth(r#"{"image":"x","file_system":"ntfs","synthetic":true,"files":[],"extra":1}"#)
            .is_err()
    );
}
