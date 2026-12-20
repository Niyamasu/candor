//! The care plan: every change of parts D, E and F (startup toggles, service start types, task
//! states, uninstalls, maintenance commands) listed with its risk, reason, previous and new
//! value before anything runs, hashed like a cleanup plan.
//!
//! A care plan is the only input of the care executor; nothing in D, E or F changes the system
//! any other way. Reversible actions carry the exact previous value, so undo writes back the
//! same bytes and drift (the value changed since Candor wrote it) is detectable.

use candor_os::{
    ApprovedSlot, FileTime, Limitation, Message, OsCommand, ServiceStartConfig, TaskPath,
    TaskState, UninstallCommand, WideText,
};
use candor_rules::RiskLevel;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::error::CareError;
use crate::cleaning::{ItemId, PlanHash, PlanId};

/// The care-plan format version.
pub const CARE_PLAN_SCHEMA_VERSION: u32 = 1;

/// What a care plan changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CarePlanKind {
    /// Startup entries, services and tasks (part D).
    Startup,
    /// Uninstalls (part E).
    Software,
    /// Optimize-Volume and `chkdsk /scan` (part F).
    Maintenance,
    /// Undo of recorded startup changes.
    Undo,
} // End of enum CarePlanKind.

/// When an item needs the elevated helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElevationNeed {
    /// Never (current-user scope).
    None,
    /// Always (service start types, `chkdsk`, Optimize-Volume).
    Always,
    /// Only when the direct call is refused with access denied (system tasks), and only with
    /// the user's explicit opt-in.
    OnAccessDenied,
} // End of enum ElevationNeed.

/// One change, with the exact previous value where it can be undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum CareAction {
    /// Write or delete one current-user `StartupApproved` value (`None` = value absent).
    StartupApproved {
        /// The value's location.
        slot: ApprovedSlot,
        /// The raw bytes before the change.
        previous: Option<Vec<u8>>,
        /// The raw bytes after the change.
        new: Option<Vec<u8>>,
    },
    /// Change one service's start configuration (elevated).
    ServiceStart {
        /// The service name.
        service: WideText,
        /// The configuration before the change.
        previous: ServiceStartConfig,
        /// The configuration after the change.
        new: ServiceStartConfig,
    },
    /// Enable or disable one scheduled task.
    TaskState {
        /// The task.
        task: TaskPath,
        /// The state before the change.
        previous: TaskState,
        /// The state after the change.
        new: TaskState,
    },
    /// Start a program's own uninstaller (not reversible by Candor).
    Uninstall {
        /// The command, from the program's `UninstallString` or `msiexec /x`.
        command: UninstallCommand,
    },
    /// Run one OS maintenance tool from the elevated catalogue (not reversible).
    OsMechanism {
        /// The exact command.
        command: OsCommand,
    },
} // End of enum CareAction.

/// The value read back right before a write or an undo, for the drift check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum CurrentValue {
    /// A `StartupApproved` value (`None` = absent).
    Approved(Option<Vec<u8>>),
    /// A service's start configuration.
    Service(ServiceStartConfig),
    /// A task's state.
    Task(TaskState),
} // End of enum CurrentValue.

impl CareAction {
    /// The action that restores the previous value, for reversible actions; `None` for
    /// uninstalls and OS mechanisms.
    #[must_use]
    pub fn reverse(&self) -> Option<Self> {
        match self {
            Self::StartupApproved {
                slot,
                previous,
                new,
            } => Some(Self::StartupApproved {
                slot: slot.clone(),
                previous: new.clone(),
                new: previous.clone(),
            }),
            Self::ServiceStart {
                service,
                previous,
                new,
            } => Some(Self::ServiceStart {
                service: service.clone(),
                previous: *new,
                new: *previous,
            }),
            Self::TaskState {
                task,
                previous,
                new,
            } => Some(Self::TaskState {
                task: task.clone(),
                previous: *new,
                new: *previous,
            }),
            Self::Uninstall { .. } | Self::OsMechanism { .. } => None,
        } // End of match self.
    } // End of fn reverse.

    /// True when `current` equals the value this action expects to find before it runs (its
    /// `previous`); false for a different kind of value, and for irreversible actions.
    #[must_use]
    pub fn expects(&self, current: &CurrentValue) -> bool {
        match (self, current) {
            (Self::StartupApproved { previous, .. }, CurrentValue::Approved(value)) => {
                previous == value
            }
            (Self::ServiceStart { previous, .. }, CurrentValue::Service(value)) => {
                previous == value
            }
            (Self::TaskState { previous, .. }, CurrentValue::Task(value)) => previous == value,
            _ => false,
        } // End of match (self, current).
    } // End of fn expects.

    /// True when `current` equals the value this action wrote (its `new`); a recorded change
    /// whose current value fails this has drifted and is never overwritten by undo.
    #[must_use]
    pub fn wrote(&self, current: &CurrentValue) -> bool {
        match (self, current) {
            (Self::StartupApproved { new, .. }, CurrentValue::Approved(value)) => new == value,
            (Self::ServiceStart { new, .. }, CurrentValue::Service(value)) => new == value,
            (Self::TaskState { new, .. }, CurrentValue::Task(value)) => new == value,
            _ => false,
        } // End of match (self, current).
    } // End of fn wrote.
} // End of impl CareAction.

/// One planned change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CareItem {
    /// The item id, unique in the plan.
    pub id: ItemId,
    /// What the item is, for people (an entry, service, task, program or volume name).
    pub title: String,
    /// Why it is proposed (a Fluent message).
    pub reason: Message,
    /// Safe, Review or Advanced.
    pub risk: RiskLevel,
    /// Pre-selected; only Safe items may be (Review and Advanced never are).
    pub preselected: bool,
    /// The change.
    pub action: CareAction,
    /// Whether the elevated helper is needed.
    pub elevation: ElevationNeed,
    /// The size the installer reports, in bytes (uninstalls).
    pub reported_bytes: Option<u64>,
    /// The size Candor measured, in bytes (uninstalls).
    pub measured_bytes: Option<u64>,
} // End of struct CareItem.

/// Whether a restore point is offered before the plan's Advanced items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "offer", rename_all = "kebab-case")]
pub enum RestorePointOffer {
    /// The plan has no Advanced item.
    NotNeeded,
    /// Offered; the user chooses when confirming.
    Offered,
    /// Not offered: Candor created or attempted one less than 24 hours ago.
    SkippedRecent {
        /// When the last one was attempted.
        last_attempt: FileTime,
    },
} // End of enum RestorePointOffer.

/// A care plan: the dry-run output of D, E and F.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CarePlan {
    /// Always [`CARE_PLAN_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The plan id.
    pub id: PlanId,
    /// What it changes.
    pub kind: CarePlanKind,
    /// When it was built.
    pub created_at: FileTime,
    /// Every item.
    pub items: Vec<CareItem>,
    /// The restore-point offer.
    pub restore_point: RestorePointOffer,
    /// What could not be read or planned.
    pub limitations: Vec<Limitation>,
} // End of struct CarePlan.

impl CarePlan {
    /// The item with `id`.
    #[must_use]
    pub fn item(&self, id: ItemId) -> Option<&CareItem> {
        self.items.iter().find(|item| item.id == id)
    } // End of fn item.

    /// True when any item is Advanced.
    #[must_use]
    pub fn has_advanced(&self) -> bool {
        self.items
            .iter()
            .any(|item| item.risk == RiskLevel::Advanced)
    } // End of fn has_advanced.

    /// Checks the plan's invariants: unique ids, and only Safe items pre-selected.
    ///
    /// # Errors
    ///
    /// [`CareError::DuplicateItem`] and [`CareError::PreselectedNotSafe`].
    pub fn validate(&self) -> Result<(), CareError> {
        let mut seen: Vec<ItemId> = Vec::with_capacity(self.items.len());

        for item in &self.items {
            let is_duplicate = seen.contains(&item.id);

            if is_duplicate {
                return Err(CareError::DuplicateItem(item.id));
            } // End of if is_duplicate.

            let is_unsafe_preselection = item.preselected && item.risk != RiskLevel::Safe;

            if is_unsafe_preselection {
                return Err(CareError::PreselectedNotSafe(item.id));
            } // End of if is_unsafe_preselection.

            seen.push(item.id);
        } // End of for item.

        Ok(())
    } // End of fn validate.
} // End of impl CarePlan.

/// The hashed view of a care plan.
#[derive(Serialize)]
struct HashedCarePlan<'a> {
    /// The plan id.
    id: &'a PlanId,
    /// The kind.
    kind: CarePlanKind,
    /// Every item.
    items: &'a [CareItem],
    /// The restore-point offer.
    restore_point: RestorePointOffer,
} // End of struct HashedCarePlan.

/// SHA-256 of the plan's canonical JSON (id, kind, items, restore-point offer); any change to
/// any item changes it.
///
/// # Errors
///
/// [`CareError::Encode`] when the plan cannot be encoded.
pub fn care_plan_hash(plan: &CarePlan) -> Result<PlanHash, CareError> {
    let view = HashedCarePlan {
        id: &plan.id,
        kind: plan.kind,
        items: &plan.items,
        restore_point: plan.restore_point,
    };
    let value: serde_json::Value = serde_json::to_value(&view).map_err(CareError::encode)?;
    let canonical: Vec<u8> = serde_json::to_vec(&value).map_err(CareError::encode)?;
    let digest: [u8; 32] = Sha256::digest(&canonical).into();

    Ok(PlanHash(digest))
} // End of fn care_plan_hash.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{ApprovedKind, StartupScope};

    fn approved_item(id: u32, risk: RiskLevel, preselected: bool) -> CareItem {
        CareItem {
            id: ItemId(id),
            title: "OneDrive".to_owned(),
            reason: Message::new("startup-title"),
            risk,
            preselected,
            action: CareAction::StartupApproved {
                slot: ApprovedSlot {
                    scope: StartupScope::User,
                    kind: ApprovedKind::Run,
                    value_name: WideText::from("OneDrive"),
                },
                previous: Some(vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                new: Some(vec![3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]),
            },
            elevation: ElevationNeed::None,
            reported_bytes: None,
            measured_bytes: None,
        }
    } // End of fn approved_item.

    fn plan(items: Vec<CareItem>) -> CarePlan {
        CarePlan {
            schema_version: CARE_PLAN_SCHEMA_VERSION,
            id: PlanId("care-1".to_owned()),
            kind: CarePlanKind::Startup,
            created_at: FileTime(1),
            items,
            restore_point: RestorePointOffer::NotNeeded,
            limitations: Vec::new(),
        }
    } // End of fn plan.

    #[test]
    fn reverse_swaps_previous_and_new_and_round_trips() {
        let action: CareAction = approved_item(1, RiskLevel::Review, false).action;
        let reversed: Option<CareAction> = action.reverse();
        let back: Option<CareAction> = reversed.as_ref().and_then(CareAction::reverse);

        assert_ne!(reversed.as_ref(), Some(&action));
        assert_eq!(back, Some(action));
    } // End of fn reverse_swaps_previous_and_new_and_round_trips.

    #[test]
    fn drift_is_seen_when_the_current_value_is_not_what_was_written() {
        let action: CareAction = approved_item(1, RiskLevel::Review, false).action;
        let written = CurrentValue::Approved(Some(vec![3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]));
        let drifted = CurrentValue::Approved(Some(vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));

        assert!(action.wrote(&written));
        assert!(!action.wrote(&drifted));
        assert!(action.expects(&drifted));
        assert!(!action.wrote(&CurrentValue::Task(TaskState::Enabled)));
    } // End of fn drift_is_seen_when_the_current_value_is_not_what_was_written.

    #[test]
    fn review_items_are_never_preselected() {
        let refused: CarePlan = plan(vec![approved_item(1, RiskLevel::Review, true)]);
        let accepted: CarePlan = plan(vec![approved_item(1, RiskLevel::Review, false)]);

        assert!(matches!(
            refused.validate(),
            Err(CareError::PreselectedNotSafe(ItemId(1)))
        ));
        assert!(accepted.validate().is_ok());
    } // End of fn review_items_are_never_preselected.

    #[test]
    fn any_item_change_alters_the_hash() -> Result<(), CareError> {
        let original: CarePlan = plan(vec![approved_item(1, RiskLevel::Review, false)]);
        let mut changed: CarePlan = original.clone();

        if let Some(item) = changed.items.first_mut() {
            item.title = "Teams".to_owned();
        } // End of if let item.

        assert_ne!(care_plan_hash(&original)?, care_plan_hash(&changed)?);
        Ok(())
    } // End of fn any_item_change_alters_the_hash.
} // End of mod tests.
