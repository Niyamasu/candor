//! The candor command-line front end, as a library so its rendering is testable without the
//! real system. The `candor` binary (`main.rs`) is the composition root: it builds the
//! Windows implementations of the `candor-os` traits and passes them to [`commands`], which
//! drives `candor-core`.
//!
//! - [`args`]: the command line, with localized help, parsed into typed requests;
//!   [`care_args`] holds the Phase 2 subcommands.
//! - [`commands`]: runs `scan` and `resources` over any `candor-os` implementation.
//! - [`care`]: runs `clean`, `undo`, `quarantine purge`, `history`, `report`, `exclude` and
//!   `audit verify` over any `candor-os` implementation.
//! - [`system`]: runs `startup`, `software` and `disks` (Phase 3) over any `candor-os`
//!   implementation; [`system_args`] holds their command line and [`system_text`] their text.
//! - [`recover`]: runs `recover limits|recycle-bin|scan|image|restore` (Phase 4, part H.2)
//!   over any `candor-os` implementation; [`recover_args`] holds its command line and
//!   [`recover_text`] its text. Recovery never shares a verb or state with `undo`.
//! - [`schedule`]: runs `schedule show|apply|remove` (Phase 5) over any `TaskStore`;
//!   [`scheduled_scan`] is what the scheduled task runs (`scan --report-only --profile`).
//! - [`privacy`]: runs `privacy list|open|plan` (Phase 5, part G) over any `candor-os`
//!   implementation; its native plan is confirmed and run by `clean run`.
//! - [`data_dir`]: where Candor keeps its plans, history, audit log, logs and exclusions.
//! - [`plan_text`]: the text of a cleanup plan, its run preview and the run summary.
//! - [`text`]: the localizer as the core's `MessageFormatter`; errors become Fluent text.
//! - [`scan_report`] and [`resources_report`]: the versioned report models (`--json`).
//! - [`scan_text`] and [`resources_text`]: the text renderings.
//! - [`progress`]: progress lines for standard error.
//! - [`units`]: byte, count, percent and date formatting.
//! - [`i18n`]: the Fluent text loader.

#![forbid(unsafe_code)]

pub mod args;
pub mod care;
pub mod care_args;
pub mod commands;
pub mod data_dir;
pub mod error;
pub mod i18n;
pub mod plan_text;
pub mod privacy;
pub mod progress;
pub mod recover;
pub mod recover_args;
pub mod recover_text;
pub mod resources_report;
pub mod resources_text;
pub mod scan_report;
pub mod scan_text;
pub mod schedule;
pub mod scheduled_scan;
pub mod system;
pub mod system_args;
pub mod system_text;
pub mod text;
pub mod units;

pub use error::CliError;

/// The version of the JSON output schema (`schema_version` in every `--json` document).
/// It changes only when a field is removed or changes meaning; adding a field keeps it.
pub const SCHEMA_VERSION: u32 = 1;
