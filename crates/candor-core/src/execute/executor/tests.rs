//! Executor tests over testkit fakes: nothing is deleted, recycled, quarantined or run for
//! real; every path lives under a Sandbox of `CANDOR_TEST_ROOT`. Each test checks that the
//! executed hash equals the dry-run plan's hash.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use candor_os::{
    CancelToken, CapturedMetadata, CommandOutput, EntryMetadata, FileAttributes, FileId,
    FileIdentityInfo, FileKey, FileOperations, FileTime, FreeSpace, Message, MetadataApplied,
    OsCommand, OsError, OsErrorKind, OsOperation, OsTarget, ProcessUse, SystemProgram, Timestamps,
    VolumeSerial,
};
use candor_rules::{RiskLevel, RuleSetHash};
use candor_testkit::Sandbox;
use candor_testkit::fakes::cleaning::{
    FakeElevation, FakeFreeSpace, FakeIdentity, FakeInUse, FakeKnownFolders, FakeRecycleBin,
    FakeRunner,
};
use candor_testkit::fakes::volume::{FakeVolume, file_entry};

use super::*;
use crate::audit::{AuditReceipt, AuditRecord, MemoryAuditSink};
use crate::cleaning::exclusions::{ExclusionFile, PathExclusion, RuleExclusion};
use crate::cleaning::{
    CleanupPlan, ConfirmChannel, ExclusionScope, ItemKind, PLAN_SCHEMA_VERSION, PlanHash, PlanId,
    PlanTotals, RuleRef, SkipReason, plan_hash,
};
use crate::elevation::{
    ElevatedOperation, ElevatedOutcome, ElevatedResponse, PROTOCOL_VERSION, decode_request,
    encode_response,
};
use crate::execute::{ActionOutcome, QuarantineReceipt};
use crate::quarantine::{QuarantineEntry, QuarantineError, SessionId};

// ---------------------------------------------------------------------------------------
// Local fakes for the seams testkit does not cover.
// ---------------------------------------------------------------------------------------

/// Records permanent deletions; every other operation is unsupported.
#[derive(Debug, Default)]
struct RecordingFileOps {
    deleted: Mutex<Vec<PathBuf>>,
}

impl RecordingFileOps {
    fn deleted(&self) -> Vec<PathBuf> {
        self.deleted.lock().unwrap().clone()
    }
}

fn unsupported(operation: OsOperation, path: &Path) -> OsError {
    OsError::new(
        operation,
        OsTarget::Path(path.to_path_buf()),
        OsErrorKind::Unsupported,
    )
}

impl FileOperations for RecordingFileOps {
    fn capture(&self, path: &Path) -> Result<CapturedMetadata, OsError> {
        Err(unsupported(OsOperation::CaptureMetadata, path))
    }

    fn rename_same_volume(&self, from: &Path, _to: &Path) -> Result<(), OsError> {
        Err(unsupported(OsOperation::MoveFile, from))
    }

    fn copy_new(&self, from: &Path, _to: &Path) -> Result<(), OsError> {
        Err(unsupported(OsOperation::CopyFile, from))
    }

    fn apply_metadata(
        &self,
        path: &Path,
        _metadata: &CapturedMetadata,
    ) -> Result<MetadataApplied, OsError> {
        Err(unsupported(OsOperation::ApplyMetadata, path))
    }

    fn create_private_dir(&self, path: &Path) -> Result<(), OsError> {
        Err(unsupported(OsOperation::CreateDirectory, path))
    }

    fn delete_permanently(&self, path: &Path) -> Result<(), OsError> {
        self.deleted.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }
}

/// A quarantine route that records each step and reports a same-volume store.
#[derive(Debug, Default)]
struct RecordingQuarantine {
    begun: u32,
    moved: Vec<ItemId>,
    committed: u32,
}

impl QuarantineRoute for RecordingQuarantine {
    fn begin(&mut self, _plan: &ConfirmedPlan) -> Result<SessionId, QuarantineError> {
        self.begun += 1;
        Ok(SessionId("session-under-test".to_owned()))
    }

    fn quarantine(
        &mut self,
        item: &VerifiedItem<'_>,
    ) -> Result<QuarantineReceipt, QuarantineError> {
        self.moved.push(item.item.id);
        let entry = QuarantineEntry {
            session: SessionId("session-under-test".to_owned()),
            item: item.item.id,
            plan_hash: PlanHash([0; 32]),
            rule: item.item.rule.clone(),
            original_path: item.identity.final_path.clone(),
            stored_path: item.identity.final_path.with_extension("stored"),
            metadata: CapturedMetadata {
                identity: item.identity.clone(),
                sddl: None,
                sacl_captured: false,
                streams: Vec::new(),
            },
            content_sha256: None,
            quarantined_at: FileTime(9),
        };

        Ok(QuarantineReceipt {
            entry,
            frees_nothing_until_purge: true,
        })
    }

    fn commit(&mut self) -> Result<(), QuarantineError> {
        self.committed += 1;
        Ok(())
    }

    fn store_path(&self) -> Option<PathBuf> {
        None
    }
}

/// Records every elevation reason shown.
#[derive(Debug, Default)]
struct RecordingNotice {
    shown: Vec<ElevationRecord>,
}

impl ElevationNotice for RecordingNotice {
    fn before_elevation(&mut self, record: &ElevationRecord) {
        self.shown.push(record.clone());
    }
}

/// An audit sink that refuses every record.
#[derive(Debug, Default)]
struct RefusingAudit;

impl AuditSink for RefusingAudit {
    fn append(&mut self, _event: AuditEvent, _time: FileTime) -> Result<AuditReceipt, AuditError> {
        Err(AuditError::Encode("refused by the test".to_owned()))
    }

    fn head(&self) -> Option<AuditReceipt> {
        None
    }
}

// ---------------------------------------------------------------------------------------
// Fixture.
// ---------------------------------------------------------------------------------------

/// Every dependency of one run, all fakes, rooted in a Sandbox.
struct Fixture {
    sandbox: Sandbox,
    identity: FakeIdentity,
    in_use: FakeInUse,
    free_space: FakeFreeSpace,
    bin: FakeRecycleBin,
    file_ops: RecordingFileOps,
    volume: FakeVolume,
    runner: FakeRunner,
    elevation: FakeElevation,
    exclusions: ExclusionList,
    protected: ProtectedPaths,
    quarantine: RecordingQuarantine,
    audit: MemoryAuditSink,
    notice: RecordingNotice,
    cancel: CancelToken,
    lookup: DiskCleanupLookup,
}

fn root_of(path: &Path) -> PathBuf {
    super::super::volumes::volume_root(path).unwrap()
}

fn reading(root: &Path, free: u64) -> FreeSpace {
    FreeSpace {
        volume_root: root.to_path_buf(),
        free_bytes: free,
        caller_free_bytes: free,
        total_bytes: 1 << 40,
        taken_at: FileTime(5),
    }
}

fn test_handler(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "test.cleanup.a" => Some("Handler A"),
        "test.cleanup.b" => Some("Handler B"),
        _ => None,
    }
}

impl Fixture {
    fn new(name: &str) -> Self {
        let sandbox = Sandbox::new(name).unwrap();
        let protected =
            ProtectedPaths::from_known_folders(&FakeKnownFolders::under(sandbox.path())).unwrap();
        let volume = FakeVolume::new(sandbox.path());
        let fixture = Self {
            identity: FakeIdentity::default(),
            in_use: FakeInUse::default(),
            free_space: FakeFreeSpace::default(),
            bin: FakeRecycleBin::default(),
            file_ops: RecordingFileOps::default(),
            volume,
            runner: FakeRunner::default(),
            elevation: FakeElevation::default(),
            exclusions: ExclusionList::from_file(ExclusionFile {
                schema_version: 1,
                ..ExclusionFile::default()
            })
            .unwrap(),
            protected,
            quarantine: RecordingQuarantine::default(),
            audit: MemoryAuditSink::default(),
            notice: RecordingNotice::default(),
            cancel: CancelToken::new(),
            lookup: DiskCleanupLookup::from_parts(test_handler, 7),
            sandbox,
        };
        let root: PathBuf = root_of(fixture.sandbox.path());

        fixture.free_space.push(reading(&root, 1_000));
        fixture.free_space.push(reading(&root, 5_000));
        fixture
    }

    /// A path in the sandboxed current user's temp folder.
    fn temp(&self, name: &str) -> PathBuf {
        self.sandbox
            .path()
            .join("Users")
            .join("me")
            .join("AppData")
            .join("Local")
            .join("Temp")
            .join(name)
    }

    fn identity_for(path: &Path, id: u32, size: u64) -> FileIdentityInfo {
        FileIdentityInfo {
            key: key(id),
            final_path: path.to_path_buf(),
            link_count: 1,
            attributes: FileAttributes(FileAttributes::ARCHIVE),
            reparse_tag: None,
            logical_size: size,
            allocated_size: Some(size),
            times: Timestamps {
                created: Some(FileTime(1)),
                last_write: Some(FileTime(2)),
                last_access: Some(FileTime(3)),
            },
        }
    }

    /// A file item whose identity is registered as planned.
    fn file_item(&self, id: u32, path: &Path, action: PlanAction) -> PlanItem {
        let size: u64 = 100 + u64::from(id);

        self.identity
            .set(path.to_path_buf(), Self::identity_for(path, id, size));
        item(id, path, ItemKind::File, size, action)
    }

    fn set_exclusions(&mut self, file: ExclusionFile) {
        self.exclusions = ExclusionList::from_file(file).unwrap();
    }

    fn run(
        &mut self,
        plan: &CleanupPlan,
        selected: &[u32],
    ) -> Result<ExecutionSummary, ExecuteError> {
        self.run_with_audit(plan, selected, None)
    }

    fn run_with_audit(
        &mut self,
        plan: &CleanupPlan,
        selected: &[u32],
        audit: Option<&mut dyn AuditSink>,
    ) -> Result<ExecutionSummary, ExecuteError> {
        let hash: PlanHash = plan_hash(plan).unwrap();
        let ids: Vec<ItemId> = selected.iter().map(|id| ItemId(*id)).collect();
        let confirmed =
            ConfirmedPlan::confirm(plan.clone(), &hash, &ids, ConfirmChannel::Cli, FileTime(4))
                .unwrap();
        let clock = || FileTime(10);
        let audit: &mut dyn AuditSink = match audit {
            Some(sink) => sink,
            None => &mut self.audit,
        };
        let deps = ExecutorDeps {
            identity: &self.identity,
            in_use: &self.in_use,
            free_space: &self.free_space,
            recycle_bin: &self.bin,
            file_ops: &self.file_ops,
            volume: &self.volume,
            runner: &self.runner,
            elevation: &self.elevation,
            exclusions: &self.exclusions,
            protected: &self.protected,
            quarantine: &mut self.quarantine,
            audit,
            notice: &mut self.notice,
            clock: &clock,
            cancel: &self.cancel,
        };
        let summary = Executor::new(deps)
            .with_disk_cleanup(self.lookup)
            .run(&confirmed)?;

        // D13: what ran is exactly what the dry run showed.
        assert_eq!(summary.plan_hash, hash);
        assert_eq!(summary.plan_hash, confirmed.hash());
        Ok(summary)
    }

    fn audit_records(&self) -> Vec<AuditRecord> {
        self.audit
            .lines()
            .iter()
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect()
    }
}

fn key(id: u32) -> FileKey {
    FileKey {
        volume: VolumeSerial(0xCA4D),
        file: FileId(u128::from(id) + 1),
    }
}

fn rule(rule_id: &str) -> RuleRef {
    RuleRef {
        rule_id: rule_id.to_owned(),
        rule_version: "1".to_owned(),
        ruleset_id: "test-set".to_owned(),
        ruleset_version: "1".to_owned(),
        ruleset_hash: RuleSetHash([7; 32]),
    }
}

fn item(id: u32, path: &Path, kind: ItemKind, size: u64, action: PlanAction) -> PlanItem {
    PlanItem {
        id: ItemId(id),
        path: path.to_path_buf(),
        file_key: Some(key(id)),
        kind,
        logical_size: size,
        allocated_size: size,
        last_write: Some(FileTime(2)),
        link_count: 1,
        reason: Message::new("test-reason"),
        risk: RiskLevel::Safe,
        action,
        rule: rule("test.temp"),
        cloud_warning: None,
        preselected: false,
    }
}

fn mechanism_item(
    id: u32,
    path: &Path,
    rule_id: &str,
    command: OsCommand,
    admin: bool,
) -> PlanItem {
    let action = PlanAction::OsMechanism {
        command,
        dry_run: None,
        needs_admin: admin,
    };
    let mut line = item(id, path, ItemKind::Mechanism, 0, action);

    line.file_key = None;
    line.last_write = None;
    line.risk = RiskLevel::Advanced;
    line.rule = rule(rule_id);
    line
}

fn plan(items: Vec<PlanItem>) -> CleanupPlan {
    CleanupPlan {
        schema_version: PLAN_SCHEMA_VERSION,
        id: PlanId("test-run-1".to_owned()),
        created_at: FileTime(1),
        items,
        skipped: Vec::new(),
        totals: PlanTotals::default(),
        limitations: Vec::new(),
    }
}

fn command(program: SystemProgram, args: &[&str]) -> OsCommand {
    OsCommand {
        program,
        args: args.iter().map(OsString::from).collect(),
    }
}

fn outcome(summary: &ExecutionSummary, id: u32) -> ActionOutcome {
    summary
        .results
        .iter()
        .find(|result| result.item == ItemId(id))
        .unwrap()
        .outcome
        .clone()
}

fn skipped(reason: SkipReason) -> ActionOutcome {
    ActionOutcome::Skipped { reason }
}

fn exclude_paths(paths: Vec<PathExclusion>) -> ExclusionFile {
    ExclusionFile {
        schema_version: 1,
        paths,
        ..ExclusionFile::default()
    }
}

// ---------------------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------------------

#[test]
fn execute_recycles_a_verified_item_and_audits_it() {
    let mut fixture = Fixture::new("exec-recycle");
    let path = fixture.temp("old.tmp");
    let plan = plan(vec![fixture.file_item(0, &path, PlanAction::Recycle)]);

    let summary = fixture.run(&plan, &[0]).unwrap();
    let records = fixture.audit_records();

    assert_eq!(outcome(&summary, 0), ActionOutcome::Done);
    assert_eq!(fixture.bin.recycled(), vec![path.clone()]);
    assert!(fixture.file_ops.deleted().is_empty());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].event.action, AuditAction::Recycle);
    assert_eq!(records[0].event.outcome, AuditOutcome::Done);
    assert_eq!(records[0].event.plan_hash, Some(summary.plan_hash));
    assert_eq!(summary.results[0].audit_seq, Some(1));
    assert_eq!(summary.audit_head, fixture.audit.head());
}

#[test]
fn execute_skips_an_item_excluded_after_planning() {
    let mut fixture = Fixture::new("exec-exclusion-after-plan");
    let path = fixture.temp("keep.tmp");
    let plan = plan(vec![fixture.file_item(0, &path, PlanAction::Recycle)]);

    // The exclusion arrives after the plan was built and confirmed.
    fixture.set_exclusions(exclude_paths(vec![PathExclusion {
        path: path.clone(),
        scope: ExclusionScope::Exact,
    }]));
    let summary = fixture.run(&plan, &[0]).unwrap();
    let records = fixture.audit_records();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::Excluded));
    assert!(fixture.bin.recycled().is_empty());
    assert_eq!(records[0].event.outcome, AuditOutcome::Skipped);
}

#[test]
fn execute_skips_when_the_final_path_is_excluded() {
    let mut fixture = Fixture::new("exec-final-path-excluded");
    let path = fixture.temp("link-parent").join("data.tmp");
    let real_folder = fixture.temp("real");
    let plan = plan(vec![fixture.file_item(0, &path, PlanAction::Recycle)]);
    let mut resolved = Fixture::identity_for(&real_folder.join("data.tmp"), 0, 100);

    // A parent junction resolves into an excluded folder.
    resolved.final_path = real_folder.join("data.tmp");
    fixture.identity.set(path.clone(), resolved);
    fixture.set_exclusions(exclude_paths(vec![PathExclusion {
        path: real_folder,
        scope: ExclusionScope::Subtree,
    }]));
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::Excluded));
    assert!(fixture.bin.recycled().is_empty());
}

#[test]
fn execute_skips_an_excluded_rule() {
    let mut fixture = Fixture::new("exec-rule-excluded");
    let path = fixture.temp("rule.tmp");
    let plan = plan(vec![fixture.file_item(0, &path, PlanAction::Recycle)]);

    fixture.set_exclusions(ExclusionFile {
        schema_version: 1,
        rules: vec![RuleExclusion {
            id: "test.temp".to_owned(),
        }],
        ..ExclusionFile::default()
    });
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::Excluded));
}

#[test]
fn execute_skips_items_whose_key_size_or_presence_changed() {
    let mut fixture = Fixture::new("exec-changed");
    let other_key = fixture.temp("other-key.tmp");
    let grown = fixture.temp("grown.tmp");
    let gone = fixture.temp("gone.tmp");
    let same = fixture.temp("same.tmp");
    let plan = plan(vec![
        fixture.file_item(0, &other_key, PlanAction::Recycle),
        fixture.file_item(1, &grown, PlanAction::Recycle),
        fixture.file_item(2, &gone, PlanAction::Recycle),
        fixture.file_item(3, &same, PlanAction::Recycle),
    ]);
    let mut replaced = Fixture::identity_for(&other_key, 0, 100);
    let mut bigger = Fixture::identity_for(&grown, 1, 101);

    replaced.key = key(99);
    bigger.logical_size = 5_000;
    fixture.identity.set(other_key, replaced);
    fixture.identity.set(grown, bigger);
    fixture.identity.remove(&gone);
    let summary = fixture.run(&plan, &[0, 1, 2, 3]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::ChangedSincePlan));
    assert_eq!(outcome(&summary, 1), skipped(SkipReason::ChangedSincePlan));
    assert_eq!(outcome(&summary, 2), skipped(SkipReason::ChangedSincePlan));
    assert_eq!(outcome(&summary, 3), ActionOutcome::Done);
    assert_eq!(fixture.bin.recycled(), vec![same]);
}

#[test]
fn execute_skips_a_file_in_use() {
    let mut fixture = Fixture::new("exec-in-use");
    let held = fixture.temp("held.log");
    let free = fixture.temp("free.log");
    let plan = plan(vec![
        fixture.file_item(0, &held, PlanAction::Recycle),
        fixture.file_item(1, &free, PlanAction::Recycle),
    ]);

    fixture.in_use.hold(
        held.clone(),
        ProcessUse {
            pid: 42,
            start_time: FileTime(1),
            name: "editor.exe".to_owned(),
        },
    );
    let summary = fixture.run(&plan, &[0, 1]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::InUse));
    assert_eq!(outcome(&summary, 1), ActionOutcome::Done);
    assert_eq!(fixture.bin.recycled(), vec![free]);
}

#[test]
fn execute_never_touches_a_cloud_placeholder() {
    let mut fixture = Fixture::new("exec-cloud");
    let path = fixture.temp("synced.docx");
    let plan = plan(vec![fixture.file_item(
        0,
        &path,
        PlanAction::PermanentDelete,
    )]);
    let mut cloud = Fixture::identity_for(&path, 0, 100);

    cloud.attributes = FileAttributes(FileAttributes::RECALL_ON_DATA_ACCESS);
    fixture.identity.set(path.clone(), cloud);
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::CloudPlaceholder));
    assert!(fixture.file_ops.deleted().is_empty());
}

#[test]
fn execute_skips_recycle_on_a_volume_without_a_recycle_bin_and_never_deletes() {
    let mut fixture = Fixture::new("exec-no-recycle-bin");
    let path = fixture.temp("share.tmp");
    let plan = plan(vec![fixture.file_item(0, &path, PlanAction::Recycle)]);

    fixture.bin = FakeRecycleBin::default().refuse_under(fixture.sandbox.path().to_path_buf());
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::NoRecycleBin));
    assert!(fixture.file_ops.deleted().is_empty());
    assert!(fixture.bin.recycled().is_empty());
}

#[test]
fn execute_deletes_permanently_only_the_items_chosen_for_it() {
    let mut fixture = Fixture::new("exec-permanent-choice");
    let recycled = fixture.temp("to-bin.tmp");
    let deleted = fixture.temp("to-delete.tmp");
    let plan = plan(vec![
        fixture.file_item(0, &recycled, PlanAction::Recycle),
        fixture.file_item(1, &deleted, PlanAction::PermanentDelete),
    ]);

    let summary = fixture.run(&plan, &[0, 1]).unwrap();

    assert_eq!(outcome(&summary, 0), ActionOutcome::Done);
    assert_eq!(outcome(&summary, 1), ActionOutcome::Done);
    assert_eq!(fixture.bin.recycled(), vec![recycled]);
    assert_eq!(fixture.file_ops.deleted(), vec![deleted]);
    assert_eq!(
        fixture.audit_records()[1].event.action,
        AuditAction::PermanentDelete
    );
}

#[test]
fn execute_deletes_a_folder_bottom_up_from_its_own_walk() {
    let mut fixture = Fixture::new("exec-folder-walk");
    let folder = fixture.temp("build-cache");
    let nested = folder.join("sub");
    let mut folder_item = fixture.file_item(0, &folder, PlanAction::PermanentDelete);

    folder_item.kind = ItemKind::Directory;
    folder_item.logical_size = 3;
    let plan = plan(vec![folder_item]);
    fixture.volume.add_dir(&folder);
    fixture.volume.add_file(folder.join("a.bin"), 1);
    fixture.volume.add_dir(&nested);
    fixture.volume.add_file(nested.join("b.bin"), 2);
    let summary = fixture.run(&plan, &[0]).unwrap();
    let deleted = fixture.file_ops.deleted();
    let position = |path: &Path| deleted.iter().position(|known| known == path).unwrap();

    assert_eq!(outcome(&summary, 0), ActionOutcome::Done);
    assert_eq!(deleted.len(), 4);
    assert_eq!(deleted.last(), Some(&folder));
    assert!(position(&nested.join("b.bin")) < position(&nested));
}

/// A folder item of `size` bytes whose plan newest time is `newest`, holding `a.bin` (1 byte,
/// time 1) and `sub\b.bin` (2 bytes, time `newest`) under the sandbox temp folder.
fn folder_fixture(name: &str, newest: u64, size: u64) -> (Fixture, PathBuf, CleanupPlan) {
    let mut fixture = Fixture::new(name);
    let folder = fixture.temp("build-cache");
    let mut folder_item = fixture.file_item(0, &folder, PlanAction::Recycle);

    folder_item.kind = ItemKind::Directory;
    folder_item.logical_size = size;
    folder_item.last_write = Some(FileTime(newest));
    fixture.volume.add_dir(&folder);
    fixture.volume.add_file(folder.join("a.bin"), 1);
    fixture.volume.add_dir(folder.join("sub"));
    let mut newer: EntryMetadata = file_entry("b.bin", 2);
    newer.times.last_write = Some(FileTime(newest));
    fixture
        .volume
        .add_entry(folder.join("sub").join("b.bin"), newer);

    (fixture, folder, plan(vec![folder_item]))
}

#[test]
fn execute_acts_on_a_folder_whose_nested_file_is_newer_than_the_folder() {
    // The folder's own time is 2; the plan's newest time (9) comes from a file inside it.
    let (mut fixture, folder, plan) = folder_fixture("exec-folder-nested-newer", 9, 3);

    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), ActionOutcome::Done);
    assert_eq!(fixture.bin.recycled(), vec![folder]);
}

#[test]
fn execute_skips_a_folder_whose_content_changed_after_planning() {
    // Planned with newest 8 and 3 bytes: a nested write (time 9) or a size change shows.
    let (mut newer_fixture, _, newer_plan) = folder_fixture("exec-folder-nested-write", 9, 3);
    let mut stale = newer_plan.clone();
    stale.items[0].last_write = Some(FileTime(8));
    let (mut size_fixture, _, mut size_plan) = folder_fixture("exec-folder-nested-size", 9, 3);
    size_plan.items[0].logical_size = 4;

    let newer = newer_fixture.run(&stale, &[0]).unwrap();
    let resized = size_fixture.run(&size_plan, &[0]).unwrap();

    assert_eq!(outcome(&newer, 0), skipped(SkipReason::ChangedSincePlan));
    assert_eq!(outcome(&resized, 0), skipped(SkipReason::ChangedSincePlan));
    assert!(newer_fixture.bin.recycled().is_empty());
    assert!(size_fixture.bin.recycled().is_empty());
}

#[test]
fn execute_skips_a_folder_with_a_file_in_use_inside_it() {
    let (mut fixture, folder, plan) = folder_fixture("exec-folder-in-use", 9, 3);

    fixture.in_use.hold(
        folder.join("sub").join("b.bin"),
        ProcessUse {
            pid: 42,
            start_time: FileTime(1),
            name: "editor.exe".to_owned(),
        },
    );
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::InUse));
    assert!(fixture.bin.recycled().is_empty());
    assert!(fixture.in_use.asked().contains(&folder.join("a.bin")));
}

#[test]
fn execute_refuses_a_folder_holding_a_cloud_placeholder_or_an_excluded_entry() {
    let mut fixture = Fixture::new("exec-folder-refused");
    let cloud_folder = fixture.temp("cloud-folder");
    let kept_folder = fixture.temp("kept-folder");
    let mut items = vec![
        fixture.file_item(0, &cloud_folder, PlanAction::PermanentDelete),
        fixture.file_item(1, &kept_folder, PlanAction::PermanentDelete),
    ];

    for line in &mut items {
        line.kind = ItemKind::Directory;
    }
    let plan = plan(items);
    let mut placeholder: EntryMetadata = file_entry("online-only.docx", 10);

    placeholder.attributes = FileAttributes(FileAttributes::RECALL_ON_DATA_ACCESS);
    fixture.volume.add_dir(&cloud_folder);
    fixture.volume.add_file(cloud_folder.join("local.txt"), 1);
    fixture
        .volume
        .add_entry(cloud_folder.join("online-only.docx"), placeholder);
    fixture.volume.add_dir(&kept_folder);
    fixture.volume.add_file(kept_folder.join("keep.me"), 1);
    fixture.set_exclusions(exclude_paths(vec![PathExclusion {
        path: kept_folder.join("keep.me"),
        scope: ExclusionScope::Exact,
    }]));
    let summary = fixture.run(&plan, &[0, 1]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::CloudPlaceholder));
    assert_eq!(outcome(&summary, 1), skipped(SkipReason::Excluded));
    assert!(fixture.file_ops.deleted().is_empty());
}

#[test]
fn execute_quarantines_and_states_that_same_disk_frees_nothing_until_purge() {
    let mut fixture = Fixture::new("exec-quarantine");
    let first = fixture.temp("q1.tmp");
    let second = fixture.temp("q2.tmp");
    let plan = plan(vec![
        fixture.file_item(0, &first, PlanAction::Quarantine),
        fixture.file_item(1, &second, PlanAction::Quarantine),
    ]);

    let summary = fixture.run(&plan, &[0, 1]).unwrap();
    let ids: Vec<&str> = summary
        .limitations
        .iter()
        .map(|limitation| limitation.what().id())
        .collect();

    assert_eq!(fixture.quarantine.begun, 1);
    assert_eq!(fixture.quarantine.moved, vec![ItemId(0), ItemId(1)]);
    assert_eq!(fixture.quarantine.committed, 1);
    assert_eq!(summary.held_until_purge_bytes, 100 + 101);
    assert!(ids.contains(&"execute-limitation-held-until-purge"));
}

#[test]
fn execute_sends_an_admin_mechanism_through_elevation_never_the_runner() {
    let mut fixture = Fixture::new("exec-admin-mechanism");
    let dism = command(
        SystemProgram::Dism,
        &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
    );
    let plan = plan(vec![mechanism_item(
        0,
        fixture.sandbox.path(),
        "test.winsxs",
        dism.clone(),
        true,
    )]);
    let response = ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome: ElevatedOutcome::Done {
            exit_code: Some(0),
            stdout: Vec::new(),
        },
    };

    fixture
        .elevation
        .push_response(encode_response(&response).unwrap());
    let summary = fixture.run(&plan, &[0]).unwrap();
    let requests = fixture.elevation.requests();
    let request = decode_request(&requests[0]).unwrap();
    let records = fixture.audit_records();

    assert_eq!(requests.len(), 1);
    assert_eq!(
        request.operation,
        ElevatedOperation::RunOsMechanism {
            plan_hash: summary.plan_hash,
            item: ItemId(0),
            command: dism.clone(),
        }
    );
    assert!(fixture.runner.ran().is_empty());
    assert_eq!(outcome(&summary, 0), ActionOutcome::Done);
    assert_eq!(fixture.notice.shown.len(), 1);
    assert_eq!(summary.elevations, fixture.notice.shown);
    assert_eq!(records[0].event.command, Some(dism));
    assert_eq!(records[0].event.code, Some(0));
}

#[test]
fn execute_runs_a_non_admin_mechanism_with_its_exact_arguments() {
    let mut fixture = Fixture::new("exec-runner");
    let tool = command(SystemProgram::Powercfg, &["/hibernate", "off"]);
    let plan = plan(vec![mechanism_item(
        0,
        fixture.sandbox.path(),
        "test.hibernate",
        tool.clone(),
        false,
    )]);

    fixture.runner.script(
        &tool,
        CommandOutput {
            exit_code: 3,
            stdout: Vec::new(),
            stderr: Vec::new(),
        },
    );
    let summary = fixture.run(&plan, &[0]).unwrap();
    let records = fixture.audit_records();

    assert_eq!(fixture.runner.ran(), vec![tool.clone()]);
    assert!(fixture.elevation.requests().is_empty());
    assert!(fixture.notice.shown.is_empty());
    assert!(matches!(outcome(&summary, 0), ActionOutcome::Failed { .. }));
    assert_eq!(records[0].event.code, Some(3));
    assert_eq!(records[0].event.command, Some(tool));
}

#[test]
fn execute_groups_every_confirmed_disk_cleanup_item_into_one_request() {
    let mut fixture = Fixture::new("exec-disk-cleanup");
    let cleanmgr = command(SystemProgram::Cleanmgr, &["/sagerun:7"]);
    let root = fixture.sandbox.path().to_path_buf();
    let plan = plan(vec![
        mechanism_item(0, &root, "test.cleanup.a", cleanmgr.clone(), true),
        fixture.file_item(1, &fixture.temp("between.tmp"), PlanAction::Recycle),
        mechanism_item(2, &root, "test.cleanup.b", cleanmgr.clone(), true),
        mechanism_item(3, &root, "test.cleanup.excluded", cleanmgr, true),
    ]);
    let response = ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome: ElevatedOutcome::Done {
            exit_code: Some(0),
            stdout: Vec::new(),
        },
    };

    fixture.set_exclusions(ExclusionFile {
        schema_version: 1,
        rules: vec![RuleExclusion {
            id: "test.cleanup.excluded".to_owned(),
        }],
        ..ExclusionFile::default()
    });
    fixture
        .elevation
        .push_response(encode_response(&response).unwrap());
    let summary = fixture.run(&plan, &[0, 1, 2, 3]).unwrap();
    let requests = fixture.elevation.requests();
    let request = decode_request(&requests[0]).unwrap();
    let ids: Vec<ItemId> = summary.results.iter().map(|result| result.item).collect();

    assert_eq!(requests.len(), 1);
    assert_eq!(
        request.operation,
        ElevatedOperation::RunDiskCleanup {
            plan_hash: summary.plan_hash,
            item: ItemId(0),
            handlers: vec!["Handler A".to_owned(), "Handler B".to_owned()],
            profile: 7,
        }
    );
    assert_eq!(outcome(&summary, 0), ActionOutcome::Done);
    assert_eq!(outcome(&summary, 2), ActionOutcome::Done);
    assert_eq!(outcome(&summary, 3), skipped(SkipReason::Excluded));
    assert_eq!(ids, vec![ItemId(0), ItemId(1), ItemId(2), ItemId(3)]);
    assert_eq!(fixture.notice.shown[0].items, vec![ItemId(0), ItemId(2)]);
    assert!(fixture.runner.ran().is_empty());
}

#[test]
fn execute_fails_closed_without_a_disk_cleanup_handler() {
    let mut fixture = Fixture::new("exec-disk-cleanup-unknown");
    let cleanmgr = command(SystemProgram::Cleanmgr, &["/sagerun:7"]);
    let plan = plan(vec![mechanism_item(
        0,
        fixture.sandbox.path(),
        "test.cleanup.unknown",
        cleanmgr,
        true,
    )]);

    let summary = fixture.run(&plan, &[0]).unwrap();

    assert!(matches!(outcome(&summary, 0), ActionOutcome::Failed { .. }));
    assert!(fixture.elevation.requests().is_empty());
    assert!(fixture.notice.shown.is_empty());
}

#[test]
fn execute_measures_free_space_before_and_after_on_every_touched_volume() {
    let mut fixture = Fixture::new("exec-measure");
    let local = fixture.temp("local.tmp");
    let share_root = PathBuf::from(r"\\candor-test-host\share\");
    let remote = share_root.join("remote.tmp");
    let plan = plan(vec![
        fixture.file_item(0, &local, PlanAction::Recycle),
        fixture.file_item(1, &remote, PlanAction::Recycle),
    ]);

    fixture.free_space.push(reading(&share_root, 10));
    fixture.free_space.push(reading(&share_root, 30));
    let summary = fixture.run(&plan, &[0, 1]).unwrap();

    assert_eq!(summary.measurements.len(), 2);
    for measurement in &summary.measurements {
        assert!(measurement.after.is_some());
    }
    assert_eq!(summary.measurements[0].freed_bytes(), Some(4_000));
    assert_eq!(summary.measurements[1].freed_bytes(), Some(20));
}

#[test]
fn execute_stops_before_the_next_side_effect_when_the_audit_log_refuses_and_still_reports() {
    let mut fixture = Fixture::new("exec-audit-refused");
    let first = fixture.temp("first.tmp");
    let second = fixture.temp("second.tmp");
    let plan = plan(vec![
        fixture.file_item(0, &first, PlanAction::Recycle),
        fixture.file_item(1, &second, PlanAction::Recycle),
    ]);
    let mut refusing = RefusingAudit;

    let summary = fixture
        .run_with_audit(&plan, &[0, 1], Some(&mut refusing))
        .unwrap();

    assert_eq!(fixture.bin.recycled(), vec![first]);
    // The side effect that happened keeps its result; the next item never ran.
    assert_eq!(summary.results.len(), 1);
    assert_eq!(summary.results[0].item, ItemId(0));
    assert_eq!(summary.results[0].audit_seq, None);
    let halted = summary
        .limitations
        .iter()
        .find(|limitation| limitation.what().id() == "execute-limitation-audit-halted")
        .expect("the halt is reported as a Limitation");
    assert_eq!(halted.severity(), candor_os::LimitationSeverity::Partial);
    // Free space is still measured after the halt.
    assert!(summary.measurements.iter().all(|m| m.after.is_some()));
}

#[test]
fn execute_does_nothing_when_cancelled_before_the_start() {
    let mut fixture = Fixture::new("exec-cancelled");
    let path = fixture.temp("never.tmp");
    let plan = plan(vec![fixture.file_item(0, &path, PlanAction::Recycle)]);

    fixture.cancel.cancel();
    let result = fixture.run(&plan, &[0]);

    assert!(matches!(result, Err(ExecuteError::Cancelled)));
    assert!(fixture.bin.recycled().is_empty());
    assert!(fixture.audit.lines().is_empty());
}

#[test]
fn execute_refuses_file_actions_on_advanced_items() {
    let mut fixture = Fixture::new("exec-advanced-file");
    let path = fixture.temp("system.dat");
    let mut line = fixture.file_item(0, &path, PlanAction::PermanentDelete);

    line.risk = RiskLevel::Advanced;
    let plan = plan(vec![line]);
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::Protected));
    assert!(fixture.file_ops.deleted().is_empty());
}

#[test]
fn execute_never_acts_on_a_protected_final_path() {
    let mut fixture = Fixture::new("exec-protected");
    let path = fixture.temp("innocent.tmp");
    let windows_file = fixture
        .sandbox
        .path()
        .join("Windows")
        .join("System32")
        .join("x.dll");
    let plan = plan(vec![fixture.file_item(
        0,
        &path,
        PlanAction::PermanentDelete,
    )]);
    let mut resolved = Fixture::identity_for(&windows_file, 0, 100);

    resolved.final_path = windows_file;
    fixture.identity.set(path, resolved);
    let summary = fixture.run(&plan, &[0]).unwrap();

    assert_eq!(outcome(&summary, 0), skipped(SkipReason::Protected));
    assert!(fixture.file_ops.deleted().is_empty());
}
