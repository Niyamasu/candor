//! Startup and background load (PLAN.md part D): the inventory of Run and RunOnce entries,
//! Startup-folder shortcuts, scheduled tasks, services and browser extensions (read-only) with
//! publisher and risk; care plans that disable or re-enable entries; undo of recorded changes
//! with drift detection; and boot-time history from the event log (through the elevated
//! helper).
//!
//! The module makes no OS calls of its own: it reads through the `candor-os` traits in
//! [`StartupDeps`] and decodes raw values with `candor-fs-parsers`.
//!
//! - [`inventory`] lists every [`StartupItem`] with its [`Publisher`] ("not signed", never
//!   "malicious"), decoded state, risk ([`RiskSubject`], D.4) and [`ItemControl`]: only
//!   current-user Run and Startup-folder entries with a known approval format, services
//!   (except drivers) and tasks can be changed; everything else is reported only, saying why
//!   and where the user can change it.
//! - [`plan_toggle`] and [`plan_undo`] build care plans (dry runs) with the exact previous and
//!   new values; the care executor applies a confirmed one.
//! - [`boot_history`] and [`compare_boot_times`] turn boot events into a history and a
//!   measured difference or "no measurable change".
//! - [`StartupReport`] is the JSON report.

mod boot;
mod extensions;
mod ids;
mod inventory;
mod model;
mod plan;
mod report;
mod risk;
mod targets;
mod text;

pub use boot::{
    BootComparison, BootHistory, BootRecord, MIN_BOOTS_PER_SIDE, MIN_CHANGE_MS, MIN_CHANGE_PERCENT,
    SlowItem, SlowItemKind, boot_history, compare_boot_times,
};
pub use inventory::{StartupDeps, inventory};
pub use model::{
    ApprovalState, CommandTarget, ItemControl, ItemState, Publisher, StartupInventory, StartupItem,
    StartupItemId, StartupItemKind,
};
pub use plan::{Toggle, plan_toggle, plan_undo};
pub use report::{ReportItem, STARTUP_REPORT_SCHEMA_VERSION, StartupReport};
pub use risk::RiskSubject;
