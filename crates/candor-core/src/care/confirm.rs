//! [`ConfirmedCarePlan`]: a care plan the user confirmed by its hash, with the selected items
//! and the restore-point choice. The care executor accepts nothing else.

use std::collections::BTreeSet;

use candor_os::FileTime;
use serde::{Deserialize, Serialize};

use super::error::CareError;
use super::plan::{CareItem, CarePlan, RestorePointOffer, care_plan_hash};
use crate::cleaning::{ConfirmChannel, ItemId, PlanHash};

/// The user's answer to the restore-point offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestorePointChoice {
    /// Create a restore point before the first Advanced item.
    Create,
    /// Go on without one (also the only choice when none was offered).
    Skip,
} // End of enum RestorePointChoice.

/// A confirmed care plan.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmedCarePlan {
    plan: CarePlan,
    hash: PlanHash,
    selected: BTreeSet<ItemId>,
    confirmed_at: FileTime,
    channel: ConfirmChannel,
    restore_point: RestorePointChoice,
} // End of struct ConfirmedCarePlan.

impl ConfirmedCarePlan {
    /// Confirms `plan` when `presented` equals its recomputed hash and every selected id is in
    /// it.
    ///
    /// # Errors
    ///
    /// [`CareError::HashMismatch`], [`CareError::UnknownItem`], the plan's own
    /// [`CarePlan::validate`] errors, and [`CareError::RestorePointNotOffered`] for
    /// [`RestorePointChoice::Create`] on a plan that did not offer one.
    pub fn confirm(
        plan: CarePlan,
        presented: &PlanHash,
        selected: &[ItemId],
        channel: ConfirmChannel,
        confirmed_at: FileTime,
        restore_point: RestorePointChoice,
    ) -> Result<Self, CareError> {
        plan.validate()?;

        let actual: PlanHash = care_plan_hash(&plan)?;
        let is_same_plan = actual == *presented;

        if !is_same_plan {
            return Err(CareError::HashMismatch {
                presented: *presented,
                actual,
            });
        } // End of if not is_same_plan.

        let is_unoffered_create = restore_point == RestorePointChoice::Create
            && plan.restore_point != RestorePointOffer::Offered;

        if is_unoffered_create {
            return Err(CareError::RestorePointNotOffered);
        } // End of if is_unoffered_create.

        let selected: BTreeSet<ItemId> = check_selection(&plan, selected)?;

        Ok(Self {
            plan,
            hash: actual,
            selected,
            confirmed_at,
            channel,
            restore_point,
        })
    } // End of fn confirm.

    /// The confirmed plan.
    #[must_use]
    pub fn plan(&self) -> &CarePlan {
        &self.plan
    } // End of fn plan.

    /// The confirmed hash.
    #[must_use]
    pub fn hash(&self) -> PlanHash {
        self.hash
    } // End of fn hash.

    /// The selected items, in plan order.
    pub fn selected_items(&self) -> impl Iterator<Item = &CareItem> {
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

    /// The restore-point choice.
    #[must_use]
    pub fn restore_point(&self) -> RestorePointChoice {
        self.restore_point
    } // End of fn restore_point.
} // End of impl ConfirmedCarePlan.

/// Checks every selected id is in the plan.
fn check_selection(plan: &CarePlan, selected: &[ItemId]) -> Result<BTreeSet<ItemId>, CareError> {
    let mut ids: BTreeSet<ItemId> = BTreeSet::new();

    for id in selected {
        let is_known = plan.item(*id).is_some();

        if !is_known {
            return Err(CareError::UnknownItem(*id));
        } // End of if not is_known.

        ids.insert(*id);
    } // End of for id.

    Ok(ids)
} // End of fn check_selection.
