//! Shared helpers of the quarantine tests: confirmed plans and an in-memory environment.

#![cfg(test)]
#![allow(
    dead_code,
    reason = "each test binary uses a different part of the support module"
)]

use std::path::{Path, PathBuf};

use candor_core::cleaning::{
    CleanupPlan, ConfirmChannel, ConfirmedPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION, PlanAction,
    PlanId, PlanItem, PlanTotals, RuleRef, plan_hash,
};
use candor_core::execute::routes::{QuarantineReceipt, QuarantineRoute, VerifiedItem};
use candor_core::quarantine::{
    FixedClock, MemoryJournal, NoObserver, QuarantineIo, QuarantineStore, Session,
};
use candor_os::{FileIdentityInfo, FileKey, FileTime, Message};
use candor_rules::{RiskLevel, RuleSetHash};
use candor_testkit::FakeFileSystem;

/// The fake volume root.
pub const ROOT: &str = r"F:\";

/// The fake volume serial.
pub const SERIAL: u64 = 0xF00D;

/// One plan line to build.
pub struct Line {
    pub path: PathBuf,
    pub key: FileKey,
    pub kind: ItemKind,
    pub links: u32,
}

/// A rule reference for test plans.
pub fn rule() -> RuleRef {
    RuleRef {
        rule_id: "test.rule".to_owned(),
        rule_version: "1".to_owned(),
        ruleset_id: "test".to_owned(),
        ruleset_version: "1".to_owned(),
        ruleset_hash: RuleSetHash::of_bytes(b"test"),
    }
}

/// A plan item quarantining `line`.
pub fn plan_item(index: u32, line: &Line) -> PlanItem {
    PlanItem {
        id: ItemId(index),
        path: line.path.clone(),
        file_key: Some(line.key),
        kind: line.kind,
        logical_size: 1,
        allocated_size: 1,
        last_write: None,
        link_count: line.links,
        reason: Message::new("plan-reason-file").with_arg("rule", "test.rule"),
        risk: RiskLevel::Safe,
        action: PlanAction::Quarantine,
        rule: rule(),
        cloud_warning: None,
        preselected: true,
    }
}

/// A confirmed plan selecting every line.
pub fn confirmed(lines: &[Line], plan_id: &str) -> ConfirmedPlan {
    let items: Vec<PlanItem> = lines
        .iter()
        .zip(0_u32..)
        .map(|(line, index)| plan_item(index, line))
        .collect();
    let ids: Vec<ItemId> = items.iter().map(|item| item.id).collect();
    let plan = CleanupPlan {
        schema_version: PLAN_SCHEMA_VERSION,
        id: PlanId(plan_id.to_owned()),
        created_at: FileTime(1),
        items,
        skipped: Vec::new(),
        totals: PlanTotals::default(),
        limitations: Vec::new(),
    };
    let hash = plan_hash(&plan).unwrap();

    ConfirmedPlan::confirm(plan, &hash, &ids, ConfirmChannel::Cli, FileTime(2)).unwrap()
}

/// An in-memory volume with a memory journal and a fixed clock.
pub struct Env {
    pub fs: FakeFileSystem,
    pub journal: MemoryJournal,
    pub clock: FixedClock,
}

impl Env {
    pub fn new() -> Self {
        Self {
            fs: FakeFileSystem::new(Path::new(ROOT), SERIAL),
            journal: MemoryJournal::default(),
            clock: FixedClock(FileTime(100_000_000_000)),
        }
    }

    pub fn io(&self) -> QuarantineIo<'_> {
        QuarantineIo {
            files: &self.fs,
            identity: &self.fs,
            content: &self.fs,
            listing: &self.fs,
            journal: &self.journal,
            clock: &self.clock,
            observer: &NoObserver,
        }
    }

    /// A file line for `path` holding `content`.
    pub fn file(&self, path: &str, content: &[u8]) -> Line {
        let key = self.fs.add_file(Path::new(path), content).unwrap();

        Line {
            path: PathBuf::from(path),
            key,
            kind: ItemKind::File,
            links: 1,
        }
    }

    /// A folder line for `path` (create its content first).
    pub fn folder(&self, path: &str) -> Line {
        let key = self.fs.key(Path::new(path)).unwrap();

        Line {
            path: PathBuf::from(path),
            key,
            kind: ItemKind::Directory,
            links: 1,
        }
    }
}

/// Runs a whole quarantine session for `plan` and returns the session and one result per
/// item, in plan order.
pub fn run_session(
    io: QuarantineIo<'_>,
    plan: &ConfirmedPlan,
) -> (
    Session,
    Vec<Result<QuarantineReceipt, candor_core::quarantine::QuarantineError>>,
) {
    let mut store = QuarantineStore::open(Path::new(ROOT), io).unwrap();
    let id = store.begin(plan).unwrap();
    let mut results = Vec::new();

    for item in plan.selected_items() {
        let identity: Result<FileIdentityInfo, _> = io.identity.identify(&item.path);
        let result = match identity {
            Ok(found) => store.quarantine(&VerifiedItem {
                item,
                identity: &found,
            }),
            Err(error) => Err(error.into()),
        };

        results.push(result);
    }

    store.commit().unwrap();
    (Session::new(Path::new(ROOT), id).unwrap(), results)
}
