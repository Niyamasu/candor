//! [`ConfirmedPlan`]: the only input the executor accepts.
//!
//! It can be made only from a [`CleanupPlan`] plus the hash the user saw; the hash is
//! recomputed, so a plan changed after the dry run cannot run. Every selected item is listed
//! explicitly: Review items and cloud-warned items are never selected by default.

use std::collections::BTreeSet;

use candor_os::FileTime;
use serde::{Deserialize, Serialize};

use super::error::PlanError;
use super::hash::{PlanHash, plan_hash};
use super::plan::{CleanupPlan, ItemId, PlanAction, PlanItem};

/// Where the confirmation came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfirmChannel {
    /// The command line (`candor clean run --confirm <hash>`).
    Cli,
    /// The graphical interface.
    Gui,
    /// A scheduled run of Safe rules the user listed.
    Scheduled,
} // End of enum ConfirmChannel.

/// A plan the user confirmed by its hash, with the items they selected.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmedPlan {
    plan: CleanupPlan,
    hash: PlanHash,
    selected: BTreeSet<ItemId>,
    confirmed_at: FileTime,
    channel: ConfirmChannel,
} // End of struct ConfirmedPlan.

impl ConfirmedPlan {
    /// Confirms `plan` when `presented` equals its recomputed hash.
    ///
    /// # Errors
    ///
    /// [`PlanError::HashMismatch`] when the plan changed, [`PlanError::UnknownItem`] for an id
    /// not in the plan, [`PlanError::NotSelectable`] for a report-only item.
    pub fn confirm(
        plan: CleanupPlan,
        presented: &PlanHash,
        selected: &[ItemId],
        channel: ConfirmChannel,
        confirmed_at: FileTime,
    ) -> Result<Self, PlanError> {
        let actual: PlanHash = plan_hash(&plan)?;
        let is_same_plan = actual == *presented;

        if !is_same_plan {
            return Err(PlanError::HashMismatch {
                presented: *presented,
                actual,
            });
        } // End of if not is_same_plan.

        let selected: BTreeSet<ItemId> = check_selection(&plan, selected)?;

        Ok(Self {
            plan,
            hash: actual,
            selected,
            confirmed_at,
            channel,
        })
    } // End of fn confirm.

    /// The confirmed plan.
    #[must_use]
    pub fn plan(&self) -> &CleanupPlan {
        &self.plan
    } // End of fn plan.

    /// The confirmed hash.
    #[must_use]
    pub fn hash(&self) -> PlanHash {
        self.hash
    } // End of fn hash.

    /// The selected items, in id order.
    pub fn selected_items(&self) -> impl Iterator<Item = &PlanItem> {
        self.plan
            .items
            .iter()
            .filter(|item| self.selected.contains(&item.id))
    } // End of fn selected_items.

    /// When the user confirmed.
    #[must_use]
    pub fn confirmed_at(&self) -> FileTime {
        self.confirmed_at
    } // End of fn confirmed_at.

    /// Where the confirmation came from.
    #[must_use]
    pub fn channel(&self) -> ConfirmChannel {
        self.channel
    } // End of fn channel.
} // End of impl ConfirmedPlan.

/// Checks that every selected id exists and can be acted on.
fn check_selection(plan: &CleanupPlan, selected: &[ItemId]) -> Result<BTreeSet<ItemId>, PlanError> {
    let mut accepted: BTreeSet<ItemId> = BTreeSet::new();

    for id in selected {
        let item: &PlanItem = plan.item(*id).ok_or(PlanError::UnknownItem(*id))?;
        let is_report_only = matches!(item.action, PlanAction::ReportOnly);

        if is_report_only {
            return Err(PlanError::NotSelectable(*id));
        } // End of if is_report_only.

        accepted.insert(*id);
    } // End of for id.

    Ok(accepted)
} // End of fn check_selection.
