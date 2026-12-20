//! Care actions of parts D, E and F: the care plan, its confirmation by hash, the change
//! records kept in history, the restore-point offer and the executor.
//!
//! Every change of startup entries, services, tasks, installed programs and maintenance runs
//! goes through one path: area code (`startup`, `software`, `disks`) builds a [`CarePlan`]
//! (the dry run, listing every item with its risk, reason, previous and new value), the user
//! confirms its hash ([`ConfirmedCarePlan`]), and the executor stores a [`ChangeRecord`] before
//! each change, re-reads the value right before writing (drift check), writes, and reads back.
//! Leftover folders of uninstalled programs are not care items: they go through the Phase 2
//! cleaning plan and quarantine.

pub mod confirm;
pub mod error;
pub mod executor;
pub mod plan;
pub mod record;
pub mod restore_point;

pub use confirm::{ConfirmedCarePlan, RestorePointChoice};
pub use error::CareError;
pub use executor::{
    AdminConsent, CARE_SUMMARY_SCHEMA_VERSION, CareDeps, CareItemResult, CareOutcome, CareRefusal,
    CareSummary, RestorePointReport, ValueReaders, dry_run, execute, reconcile_pending,
};
pub use plan::{
    CARE_PLAN_SCHEMA_VERSION, CareAction, CareItem, CarePlan, CarePlanKind, CurrentValue,
    ElevationNeed, RestorePointOffer, care_plan_hash,
};
pub use record::{ChangeRecord, ChangeStatus};
pub use restore_point::{
    RESTORE_POINT_INTERVAL_TICKS, RestorePointOutcome, create_restore_point, decide_offer,
    restore_point_command,
};
