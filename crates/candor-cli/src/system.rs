//! The Phase 3 commands over any implementation of the `candor-os` traits: the composition
//! root (`main.rs`) passes the Windows ones, tests pass the `candor-testkit` fakes.
//!
//! - `candor startup`, `candor software`, `candor disks`: read-only listings (`disks` also
//!   stores one free-space sample per fixed volume in Candor's own history).
//! - `plan` subcommands build a care plan (the dry run), save it by id in the data folder and
//!   print it with its plan code; nothing on the system is changed.
//! - `run` reloads a saved plan, confirms it by its code, asks for an explicit restore-point
//!   answer when the plan offers one, and runs the selected items through the care executor,
//!   which records every change (with its exact previous value) before making it.
//! - `software leftovers` builds a Phase 2 cleanup plan (Review only, never pre-selected),
//!   run with `candor clean run` into the quarantine.

pub mod disks;
pub mod run;
pub mod software;
pub mod startup;

use std::path::{Path, PathBuf};

use candor_core::care::{CarePlan, RestorePointOffer, care_plan_hash, decide_offer};
use candor_core::cleaning::PlanHash;
use candor_core::software::{LeftoverRoot, LeftoverRootKind};
use candor_os::cleaning::{
    Elevation, FreeSpaceProbe, InUseProbe, KnownFolder, KnownFolders, OsCommandRunner,
};
use candor_os::{
    DriveHealthSource, FileTime, InstalledSoftware, PowerSource, ResourceProbe, ServiceStore,
    SignatureVerifier, StartupStore, TaskStore, VolumeSource, WideText,
};
use serde::Serialize;

use crate::care::{CareContext, Finish, emit, existing_history, read_optional, write_file};
use crate::data_dir::DataDir;
use crate::error::CliError;
use crate::system_args::SystemCommand;
use crate::system_text::render_care_plan;

/// The version of the saved-plan wrapper printed by `plan --json`.
pub const PLAN_OUTPUT_SCHEMA_VERSION: u32 = 1;

/// Every OS service the Phase 3 commands use.
#[derive(Clone, Copy)]
pub struct SystemDeps<'a> {
    /// Run, RunOnce and Startup-folder entries, approval values, browser files, boot events.
    pub startup: &'a dyn StartupStore,
    /// Services.
    pub services: &'a dyn ServiceStore,
    /// Scheduled tasks.
    pub tasks: &'a dyn TaskStore,
    /// Authenticode signatures (no network access).
    pub signatures: &'a dyn SignatureVerifier,
    /// Installed programs and their uninstallers.
    pub software: &'a dyn InstalledSoftware,
    /// Physical drives and their health logs.
    pub drives: &'a dyn DriveHealthSource,
    /// AC state and batteries.
    pub power: &'a dyn PowerSource,
    /// The fixed-catalogue OS command runner (`fsutil`, `manage-bde`, the restore point).
    pub runner: &'a dyn OsCommandRunner,
    /// The elevated helper, used only after `--allow-admin`.
    pub elevation: Option<&'a dyn Elevation>,
    /// Free space per volume.
    pub free_space: &'a dyn FreeSpaceProbe,
    /// The directory walker and the mounted volumes.
    pub volume: &'a dyn VolumeSource,
    /// Known folders and environment variables.
    pub folders: &'a dyn KnownFolders,
    /// The files-in-use probe (leftovers).
    pub in_use: &'a dyn InUseProbe,
    /// The process listing (leftovers).
    pub processes: &'a dyn ResourceProbe,
    /// Environment variables as exact UTF-16, for `%NAME%` in startup commands.
    pub environment: &'a [(WideText, WideText)],
    /// The folders searched for leftovers.
    pub leftover_roots: &'a [LeftoverRoot],
    /// The volume roots measured before and after uninstalls.
    pub measure_roots: &'a [PathBuf],
    /// The volume whose quarantine store takes leftovers; `None` means each item's own volume.
    pub quarantine_volume: Option<&'a Path>,
} // End of struct SystemDeps.

impl std::fmt::Debug for SystemDeps<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SystemDeps")
            .field("leftover_roots", &self.leftover_roots.len())
            .field("measure_roots", &self.measure_roots)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl std::fmt::Debug for SystemDeps.

/// A saved care plan as printed by `plan --json`: the plan and the code that confirms it.
#[derive(Debug, Serialize)]
pub struct PlanOutput<'a> {
    /// Always [`PLAN_OUTPUT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The plan code to pass to `run --confirm`.
    pub code: String,
    /// The plan.
    pub plan: &'a CarePlan,
} // End of struct PlanOutput.

/// Runs one Phase 3 command.
///
/// # Errors
///
/// The [`CliError`] that stopped the command (rendered through its Fluent message).
pub fn run_system(
    command: &SystemCommand,
    deps: SystemDeps<'_>,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    match command {
        SystemCommand::StartupList(args) => startup::list(args, deps, context),
        SystemCommand::StartupPlan(args) => startup::plan(args, deps, context),
        SystemCommand::StartupUndo(args) => startup::undo(args, deps, context),
        SystemCommand::SoftwareList(args) => software::list(args, deps, context),
        SystemCommand::SoftwarePlan(args) => software::plan(args, deps, context),
        SystemCommand::SoftwareLeftovers(args) => software::leftovers(args, deps, context),
        SystemCommand::DisksReport(args) => disks::report(args, deps, context),
        SystemCommand::DisksPlan(args) => disks::plan(args, deps, context),
        SystemCommand::Run(args) => run::run(args, deps, context),
    } // End of match command.
} // End of fn run_system.

/// The leftover roots of the known folders that exist: Program Files (both), ProgramData,
/// the roaming and the local application data. A folder that cannot be resolved is skipped
/// (the scan then simply does not look there).
#[must_use]
pub fn leftover_roots(folders: &dyn KnownFolders) -> Vec<LeftoverRoot> {
    let wanted: [(KnownFolder, LeftoverRootKind); 5] = [
        (KnownFolder::ProgramFiles, LeftoverRootKind::ProgramFiles),
        (KnownFolder::ProgramFilesX86, LeftoverRootKind::ProgramFiles),
        (KnownFolder::ProgramData, LeftoverRootKind::ProgramData),
        (
            KnownFolder::RoamingAppData,
            LeftoverRootKind::RoamingAppData,
        ),
        (KnownFolder::LocalAppData, LeftoverRootKind::LocalAppData),
    ];
    let mut roots: Vec<LeftoverRoot> = Vec::with_capacity(wanted.len());

    for (folder, kind) in wanted {
        let Ok(path) = folders.path(folder) else {
            continue;
        }; // End of let-else path.
        let is_duplicate = roots.iter().any(|root| root.path == path);

        if is_duplicate {
            continue;
        } // End of if is_duplicate.

        roots.push(LeftoverRoot { path, kind });
    } // End of for folder.

    roots
} // End of fn leftover_roots.

/// Sets the restore-point offer of `plan` from the last attempt in history (at most one per
/// 24 hours), then saves and prints it with its code.
///
/// # Errors
///
/// History, hash, encoding and file errors.
pub(crate) fn offer_save_and_print(
    mut plan: CarePlan,
    json: bool,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let now: FileTime = (context.now)();
    let last_attempt: Option<FileTime> = last_restore_point_attempt(context.data)?;
    let offer: RestorePointOffer = decide_offer(&plan, last_attempt, now);

    plan.restore_point = offer;

    let hash: PlanHash = care_plan_hash(&plan)?;

    save_care_plan(context.data, &plan)?;

    let text: String = if json {
        let output = PlanOutput {
            schema_version: PLAN_OUTPUT_SCHEMA_VERSION,
            code: hash.to_string(),
            plan: &plan,
        };

        serde_json::to_string_pretty(&output)?
    } else {
        render_care_plan(&plan, &hash, context.localizer)?
    }; // End of if json.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn offer_save_and_print.

/// The last restore-point attempt stored in history (`None` without a history yet).
fn last_restore_point_attempt(data: &DataDir) -> Result<Option<FileTime>, CliError> {
    let Some(history) = existing_history(data)? else {
        return Ok(None);
    }; // End of let-else history.
    let last: Option<FileTime> = history.last_restore_point_attempt()?;

    Ok(last)
} // End of fn last_restore_point_attempt.

/// Saves `plan` as `<data>\plans\<id>.json`.
fn save_care_plan(data: &DataDir, plan: &CarePlan) -> Result<(), CliError> {
    let path: PathBuf = data.plan_file(&plan.id.0)?;
    let json: String = serde_json::to_string_pretty(plan)?;

    write_file(&path, &json)
} // End of fn save_care_plan.

/// Loads a saved care plan.
///
/// # Errors
///
/// [`CliError::PlanNotFound`], and [`CliError::PlanUnreadable`] for a file that is not a care
/// plan of this version.
pub(crate) fn load_care_plan(data: &DataDir, plan_id: &str) -> Result<CarePlan, CliError> {
    let path: PathBuf = data.plan_file(plan_id)?;
    let Some(json) = read_optional(&path)? else {
        return Err(CliError::PlanNotFound {
            id: plan_id.to_owned(),
        });
    }; // End of let-else json.
    let Ok(plan) = serde_json::from_str::<CarePlan>(&json) else {
        return Err(CliError::PlanUnreadable { path });
    }; // End of let-else plan.
    // A plan saved by another version may mean something else by the same fields.
    let is_known_schema = plan.schema_version == candor_core::care::CARE_PLAN_SCHEMA_VERSION;

    if is_known_schema {
        Ok(plan)
    } else {
        Err(CliError::PlanUnreadable { path })
    } // End of if is_known_schema.
} // End of fn load_care_plan.
