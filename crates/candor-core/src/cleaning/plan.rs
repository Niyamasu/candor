//! The cleanup plan: every item, its size, reason, risk and action (spec rules 1 to 3).
//!
//! A [`CleanupPlan`] is built read-only from the rules; the dry run prints it with no executor.
//! Only a [`super::confirm::ConfirmedPlan`] made from it and the hash the user saw can run.

use std::path::PathBuf;

use candor_os::{FileKey, FileTime, Limitation, Message, OsCommand, SyncProvider, ToMessage};
use candor_rules::{RiskLevel, RuleSetHash};
use serde::{Deserialize, Serialize};

/// The schema version of a serialized plan (JSON reports and the dry-run output).
pub const PLAN_SCHEMA_VERSION: u32 = 1;

/// A plan's id, chosen by the caller (unique per plan; for example a time stamp plus counter).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PlanId(pub String);

/// An item's index within its plan (0-based, in plan order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ItemId(pub u32);

/// The rule behind an item: rule id and version plus the rule set's id, version and hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleRef {
    /// The rule id.
    pub rule_id: String,
    /// The rule version.
    pub rule_version: String,
    /// The rule set id.
    pub ruleset_id: String,
    /// The rule set version.
    pub ruleset_version: String,
    /// The SHA-256 of the rule file bytes.
    pub ruleset_hash: RuleSetHash,
} // End of struct RuleRef.

/// How an item would be removed; `match` must cover every variant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PlanAction {
    /// Send to the Recycle Bin.
    Recycle,
    /// Move to the quarantine store on the same volume (frees nothing until purge).
    Quarantine,
    /// Delete permanently; only after the user picked it as a separate explicit choice.
    PermanentDelete,
    /// Run an OS mechanism with exact arguments.
    OsMechanism {
        /// The real run.
        command: OsCommand,
        /// The dry-run (analysis) command, when the tool has one.
        dry_run: Option<OsCommand>,
        /// True when it runs in `candor-elevated` (the reason is shown first).
        needs_admin: bool,
    },
    /// Measured and explained only.
    ReportOnly,
} // End of enum PlanAction.

/// What a candidate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    /// One file (or a link, moved as itself).
    File,
    /// A whole folder (build folders, cache folders).
    Directory,
    /// An OS mechanism with no file of its own.
    Mechanism,
} // End of enum ItemKind.

/// One plan line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanItem {
    /// The index in the plan.
    pub id: ItemId,
    /// The path as found (OS-native; serialized losslessly, see [`super::wide_path`]).
    #[serde(with = "super::wide_path")]
    pub path: PathBuf,
    /// The file key; `None` only for [`ItemKind::Mechanism`].
    pub file_key: Option<FileKey>,
    /// File, folder or mechanism.
    pub kind: ItemKind,
    /// Logical bytes.
    pub logical_size: u64,
    /// Allocated bytes (an unknown allocated size is charged the logical size).
    pub allocated_size: u64,
    /// Last-write time, when known.
    pub last_write: Option<FileTime>,
    /// Hard-link count (an item with more links than plan lines is reported, not removed).
    pub link_count: u32,
    /// Why the item is proposed (a `plan-reason-...` message with its arguments).
    pub reason: Message,
    /// The risk level.
    pub risk: RiskLevel,
    /// The proposed action.
    pub action: PlanAction,
    /// The rule behind it.
    pub rule: RuleRef,
    /// The cloud provider syncing the item (rule 7); such items are never Safe or pre-selected.
    pub cloud_warning: Option<SyncProvider>,
    /// True when the item starts selected (only Safe items without a cloud warning).
    pub preselected: bool,
} // End of struct PlanItem.

impl PlanItem {
    /// Whether the item runs an OS tool that needs administrator rights (rule 8: such an item
    /// runs only through the elevated helper, after the user's explicit choice).
    #[must_use]
    pub fn needs_admin(&self) -> bool {
        matches!(
            self.action,
            PlanAction::OsMechanism {
                needs_admin: true,
                ..
            }
        )
    } // End of fn needs_admin.
} // End of impl PlanItem.

/// Bytes of the quarantine items among `items`: each store is on its item's own volume, so they
/// free nothing until purge (rule 6). Every front end states this figure from here.
#[must_use]
pub fn held_until_purge<'a>(items: impl IntoIterator<Item = &'a PlanItem>) -> u64 {
    items
        .into_iter()
        .filter(|item| item.action == PlanAction::Quarantine)
        .fold(0_u64, |total, item| {
            total.saturating_add(item.allocated_size)
        })
} // End of fn held_until_purge.

/// Why a candidate became no plan line; reported, never dropped silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SkipReason {
    /// On the exclusion list (path, file key or rule id).
    Excluded,
    /// Inside the protected-path policy.
    Protected,
    /// Another process holds it open.
    InUse,
    /// A cloud placeholder (not fully on this PC).
    CloudPlaceholder,
    /// A reparse point the rule would have to follow.
    ReparsePoint,
    /// More hard links than plan lines.
    ExtraHardLinks,
    /// A process the rule requires to be closed is running.
    ProcessRunning,
    /// Could not be read; the OS error is in the issue list.
    Unreadable,
    /// The file key, size or write time changed after the plan was confirmed.
    ChangedSincePlan,
    /// The volume has no Recycle Bin (recycling would delete permanently, so it is refused).
    NoRecycleBin,
} // End of enum SkipReason.

impl ToMessage for SkipReason {
    fn to_message(&self) -> Message {
        let id: &'static str = match self {
            Self::Excluded => "plan-skip-excluded",
            Self::Protected => "plan-skip-protected",
            Self::InUse => "plan-skip-in-use",
            Self::CloudPlaceholder => "plan-skip-cloud-placeholder",
            Self::ReparsePoint => "plan-skip-reparse-point",
            Self::ExtraHardLinks => "plan-skip-extra-hard-links",
            Self::ProcessRunning => "plan-skip-process-running",
            Self::Unreadable => "plan-skip-unreadable",
            Self::ChangedSincePlan => "plan-skip-changed-since-plan",
            Self::NoRecycleBin => "plan-skip-no-recycle-bin",
        }; // End of match self.

        Message::new(id)
    } // End of fn to_message.
} // End of impl ToMessage for SkipReason.

/// A candidate that did not become a plan line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSkip {
    /// The candidate path.
    #[serde(with = "super::wide_path")]
    pub path: PathBuf,
    /// The rule that matched it.
    pub rule_id: String,
    /// Why it was skipped.
    pub reason: SkipReason,
} // End of struct PlanSkip.

/// Byte and item totals by risk level, over the lines that can act (report-only lines are
/// shown but not counted, so a total never promises space nothing will free).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlanTotals {
    /// Actionable items per risk: Safe, Review, Advanced (index [`risk_index`]).
    pub items: [u64; 3],
    /// Allocated bytes per risk: Safe, Review, Advanced (index [`risk_index`]).
    pub allocated_bytes: [u64; 3],
    /// Bytes on the same volume as their quarantine store: freed only after purge (rule 6).
    pub quarantine_bytes_freed_only_after_purge: u64,
} // End of struct PlanTotals.

/// The index of `risk` in the per-risk arrays of [`PlanTotals`].
#[must_use]
pub fn risk_index(risk: RiskLevel) -> usize {
    match risk {
        RiskLevel::Safe => 0,
        RiskLevel::Review => 1,
        RiskLevel::Advanced => 2,
    } // End of match risk.
} // End of fn risk_index.

/// The read-only plan and dry-run output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupPlan {
    /// Always [`PLAN_SCHEMA_VERSION`] when built by this version.
    pub schema_version: u32,
    /// The plan id.
    pub id: PlanId,
    /// When the plan was built.
    pub created_at: FileTime,
    /// The plan lines, in id order.
    pub items: Vec<PlanItem>,
    /// Candidates that did not become lines.
    pub skipped: Vec<PlanSkip>,
    /// Totals by risk.
    pub totals: PlanTotals,
    /// What could not be checked (for example a known sync folder not registered with the OS).
    pub limitations: Vec<Limitation>,
} // End of struct CleanupPlan.

impl CleanupPlan {
    /// The item with `id`, if any.
    #[must_use]
    pub fn item(&self, id: ItemId) -> Option<&PlanItem> {
        let index: usize = usize::try_from(id.0).ok()?;

        self.items.get(index).filter(|item| item.id == id)
    } // End of fn item.
} // End of impl CleanupPlan.

#[cfg(test)]
mod tests {
    use candor_os::{OsCommand, SystemProgram};

    use super::*;

    fn item(id: u32, size: u64, action: PlanAction) -> PlanItem {
        PlanItem {
            id: ItemId(id),
            path: PathBuf::from(format!(r"D:\sandbox\item-{id}")),
            file_key: None,
            kind: ItemKind::File,
            logical_size: size,
            allocated_size: size,
            last_write: None,
            link_count: 1,
            reason: Message::new("test-reason"),
            risk: RiskLevel::Safe,
            action,
            rule: RuleRef {
                rule_id: "test.rule".to_owned(),
                rule_version: "1".to_owned(),
                ruleset_id: "test-set".to_owned(),
                ruleset_version: "1".to_owned(),
                ruleset_hash: RuleSetHash([7; 32]),
            },
            cloud_warning: None,
            preselected: false,
        }
    }

    fn mechanism(needs_admin: bool) -> PlanAction {
        PlanAction::OsMechanism {
            command: OsCommand {
                program: SystemProgram::Dism,
                args: Vec::new(),
            },
            dry_run: None,
            needs_admin,
        }
    }

    #[test]
    fn only_an_os_mechanism_marked_for_admin_needs_admin() {
        assert!(item(0, 0, mechanism(true)).needs_admin());
        assert!(!item(1, 0, mechanism(false)).needs_admin());
        assert!(!item(2, 10, PlanAction::Quarantine).needs_admin());
        assert!(!item(3, 10, PlanAction::Recycle).needs_admin());
    }

    #[test]
    fn only_quarantine_items_are_held_until_purge() {
        let items: Vec<PlanItem> = vec![
            item(0, 100, PlanAction::Quarantine),
            item(1, 1_000, PlanAction::Recycle),
            item(2, 20, PlanAction::Quarantine),
            item(3, 5_000, PlanAction::PermanentDelete),
            item(4, u64::MAX, PlanAction::Quarantine),
        ];

        assert_eq!(held_until_purge(items.iter().take(4)), 120);
        assert_eq!(held_until_purge(&items), u64::MAX);
        assert_eq!(held_until_purge(std::iter::empty()), 0);
    }
} // End of mod tests.
