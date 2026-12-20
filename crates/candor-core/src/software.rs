//! Installed software (PLAN.md part E): the inventory merged from the `Uninstall` keys, MSI and
//! AppX, with reported and measured size, install date and last use (UserAssist, approximate,
//! or Unknown); uninstall care plans that start only the program's own uninstaller; and the
//! leftover heuristic, whose findings are Review only, never pre-selected, and routed to the
//! Phase 2 cleaning plan and quarantine.
//!
//! - [`inventory`] reads every source (all hives and views), hides `SystemComponent`,
//!   `ParentKeyName` and unnamed entries and AppX frameworks but counts them
//!   ([`HiddenCounts`]), cross-checks MSI products by product code, measures each install
//!   location with the area A scanner and matches UserAssist entries.
//! - [`plan_uninstall`] turns the user's selection into a [`crate::care::CarePlan`]; last use
//!   is never a reason on its own.
//! - [`find_leftovers`] and [`leftover_cleanup_plan`] find and plan leftover folders.
//! - [`SoftwareReport`] is the serializable report.
//!
//! Everything here is read-only except what a confirmed plan later runs.

mod last_use;
pub mod leftovers;
mod measure;
mod merge;
pub mod model;
mod text;
mod uninstall;
mod wide_serde;

use candor_os::{
    CancelToken, FileTime, InstalledSoftware, KnownFolders, Limitation, LimitationSeverity,
    Message, MsiProduct, OsError, RegistryHive, RegistryView, ToMessage, UninstallEntry,
    VolumeSource,
};
use serde::Serialize;

use crate::care::CareError;
use crate::cleaning::path_compare::ComparablePath;
use crate::error::CoreError;
use last_use::{SeenEntry, decode_entries, last_use_of};
use measure::FolderMeasurer;
use merge::Merger;

pub use leftovers::{
    LEFTOVER_RULE_ID, LeftoverCandidate, LeftoverDeps, LeftoverRoot, LeftoverRootKind,
    LeftoverScan, MIN_KEY_UNITS, find_leftovers, leftover_cleanup_plan,
};
pub use merge::parse_install_date;
pub use model::{
    HiddenCounts, InstallDateMeaning, InstallDateValue, InstalledProgram, LastUse, MeasuredSize,
    ProgramId, ProgramSource, ReportedSize, ReportedUnit, SoftwareInventory, UninstallBlock,
    UninstallRoute, UnmeasuredReason, WidePath,
};
pub use uninstall::plan_uninstall;

/// Every hive and view the inventory reads.
const HIVE_VIEWS: [(RegistryHive, RegistryView); 4] = [
    (RegistryHive::LocalMachine, RegistryView::Native),
    (RegistryHive::LocalMachine, RegistryView::Wow6432),
    (RegistryHive::CurrentUser, RegistryView::Native),
    (RegistryHive::CurrentUser, RegistryView::Wow6432),
];

/// What the inventory reads.
pub struct SoftwareDeps<'a> {
    /// `Uninstall` keys, MSI, AppX and UserAssist.
    pub software: &'a dyn InstalledSoftware,
    /// The area A scanner's source, for measuring install locations.
    pub volume: &'a dyn VolumeSource,
    /// Environment variables, for `%VAR%` in uninstall strings and UserAssist folder ids.
    pub env: &'a dyn KnownFolders,
    /// Stops the inventory.
    pub cancel: &'a CancelToken,
} // End of struct SoftwareDeps.

/// A failure of the software functions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SoftwareError {
    /// The caller cancelled.
    #[error("the software inventory was cancelled")]
    Cancelled,
    /// A selected program is not in the inventory.
    #[error("program {0} is not in the inventory")]
    UnknownProgram(ProgramId),
    /// The scanner failed while measuring a folder.
    #[error("measuring a program folder failed")]
    Measure(#[source] Box<CoreError>),
    /// The uninstall plan failed its own validation.
    #[error(transparent)]
    Care(#[from] CareError),
} // End of enum SoftwareError.

impl ToMessage for SoftwareError {
    fn to_message(&self) -> Message {
        match self {
            Self::Cancelled => Message::new("software-error-cancelled"),
            Self::UnknownProgram(id) => {
                Message::new("software-error-unknown-program").with_arg("id", id.0.clone())
            }
            Self::Measure(_) => Message::new("software-error-measure"),
            Self::Care(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for SoftwareError.

/// Reads and merges every source into the inventory.
///
/// A source that cannot be read adds a limitation; the rest is still listed.
///
/// # Errors
///
/// [`SoftwareError::Cancelled`] when `deps.cancel` fired, [`SoftwareError::Measure`] when the
/// scanner failed.
pub fn inventory(
    deps: &SoftwareDeps<'_>,
    now: FileTime,
) -> Result<SoftwareInventory, SoftwareError> {
    let mut limitations: Vec<Limitation> = Vec::new();
    let msi: Vec<MsiProduct> = read_or_note(
        deps.software.msi_products(deps.cancel),
        "software-source-msi",
        &mut limitations,
    )?
    .unwrap_or_default();
    let mut merger = Merger::new(&msi, deps.env);

    for (hive, view) in HIVE_VIEWS {
        check_cancel(deps.cancel)?;
        let entries: Option<Vec<UninstallEntry>> = read_or_note(
            deps.software.uninstall_entries(hive, view),
            "software-source-uninstall",
            &mut limitations,
        )?;

        merger.add_entries(hive, view, &entries.unwrap_or_default());
    } // End of for hive and view.

    merger.add_msi_only(&msi);

    let packages = read_or_note(
        deps.software.appx_packages(deps.cancel),
        "software-source-appx",
        &mut limitations,
    )?;

    merger.add_appx(&packages.unwrap_or_default());

    let seen: Vec<SeenEntry> = user_assist_entries(deps, &mut limitations)?;
    let mut programs: Vec<InstalledProgram> = merger.programs;
    let mut measurer = FolderMeasurer::new(deps.volume, deps.cancel);

    for program in &mut programs {
        check_cancel(deps.cancel)?;
        let location: Option<&std::path::Path> = program
            .install_location
            .as_ref()
            .map(|path| path.0.as_path());

        program.measured_size = measurer.measure(location)?;
        program.last_use = last_use_of(program, &seen);
    } // End of for program.

    programs.sort_by(compare_programs);

    Ok(SoftwareInventory {
        taken_at: now,
        programs,
        hidden: merger.hidden,
        limitations,
    })
} // End of fn inventory.

/// Orders programs by folded name, then id.
fn compare_programs(left: &InstalledProgram, right: &InstalledProgram) -> std::cmp::Ordering {
    let left_name: Vec<u16> = text::fold_path(left.name.units());
    let right_name: Vec<u16> = text::fold_path(right.name.units());

    left_name
        .cmp(&right_name)
        .then_with(|| left.id.cmp(&right.id))
} // End of fn compare_programs.

/// The decoded UserAssist entries; unreadable sources and values add limitations.
fn user_assist_entries(
    deps: &SoftwareDeps<'_>,
    limitations: &mut Vec<Limitation>,
) -> Result<Vec<SeenEntry>, SoftwareError> {
    let values = read_or_note(
        deps.software.user_assist(),
        "software-source-user-assist",
        limitations,
    )?
    .unwrap_or_default();
    let (entries, unreadable): (Vec<SeenEntry>, u64) = decode_entries(&values, deps.env);
    let has_unreadable = unreadable > 0;

    if has_unreadable {
        limitations.push(Limitation::new(
            Message::new("software-user-assist-unreadable").with_arg("count", unreadable),
            Message::new("software-user-assist-unreadable-why"),
            LimitationSeverity::Info,
        ));
    } // End of if has_unreadable.

    Ok(entries)
} // End of fn user_assist_entries.

/// The value of `result`, or `None` with a limitation naming `source`; cancellation stops.
fn read_or_note<T>(
    result: Result<T, OsError>,
    source: &'static str,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<T>, SoftwareError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is_cancelled() => Err(SoftwareError::Cancelled),
        Err(error) => {
            limitations.push(Limitation::new(
                Message::new(source),
                error.to_message(),
                LimitationSeverity::Partial,
            ));
            Ok(None)
        }
    } // End of match result.
} // End of fn read_or_note.

/// Fails with [`SoftwareError::Cancelled`] once `cancel` fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), SoftwareError> {
    cancel.check().map_err(|_| SoftwareError::Cancelled)
} // End of fn check_cancel.

/// The version of the [`SoftwareReport`] JSON shape (`schema_version`).
pub const SOFTWARE_REPORT_SCHEMA_VERSION: u32 = 1;

/// The serializable software report (core JSON).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SoftwareReport {
    /// Always [`SOFTWARE_REPORT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// When the inventory was taken.
    pub taken_at: FileTime,
    /// The number of listed programs.
    pub program_count: u64,
    /// The sum of the reported sizes (installer figures; unit unverified).
    pub reported_total_bytes: u64,
    /// The sum of the measured allocated sizes, each folder counted once: programs sharing
    /// an install location, or one installed inside another's, are not counted twice.
    pub measured_total_bytes: u64,
    /// Programs whose folder could not be measured.
    pub unmeasured_count: u64,
    /// What was read but not listed.
    pub hidden: HiddenCounts,
    /// Every listed program.
    pub programs: Vec<InstalledProgram>,
    /// The note shown beside last use (approximate evidence, never a reason to uninstall).
    pub last_use_note: Message,
    /// What could not be read.
    pub limitations: Vec<Limitation>,
} // End of struct SoftwareReport.

impl SoftwareReport {
    /// The report of `inventory`.
    #[must_use]
    pub fn from_inventory(inventory: &SoftwareInventory) -> Self {
        let programs: &[InstalledProgram] = &inventory.programs;
        let reported_total_bytes: u64 = programs
            .iter()
            .filter_map(|program| program.reported_size.bytes())
            .fold(0, u64::saturating_add);
        let measured_total_bytes: u64 = measured_total(programs);
        let unmeasured: usize = programs
            .iter()
            .filter(|program| program.measured_size.allocated_bytes().is_none())
            .count();

        Self {
            schema_version: SOFTWARE_REPORT_SCHEMA_VERSION,
            taken_at: inventory.taken_at,
            program_count: u64::try_from(programs.len()).unwrap_or(u64::MAX),
            reported_total_bytes,
            measured_total_bytes,
            unmeasured_count: u64::try_from(unmeasured).unwrap_or(u64::MAX),
            hidden: inventory.hidden,
            programs: programs.to_vec(),
            last_use_note: Message::new("software-last-use-note"),
            limitations: inventory.limitations.clone(),
        }
    } // End of fn from_inventory.
} // End of impl SoftwareReport.

/// The allocated bytes of every measured install location, each folder once: equal folders
/// (case and trailing separators ignored) count once and a folder inside another counted
/// folder is skipped, since the outer walk already holds it.
fn measured_total(programs: &[InstalledProgram]) -> u64 {
    let mut folders: Vec<(ComparablePath, u64)> =
        programs.iter().filter_map(measured_folder).collect();
    let mut counted: Vec<&ComparablePath> = Vec::with_capacity(folders.len());
    let mut total: u64 = 0;

    // Sorted, an ancestor comes right before its descendants, so only the last counted
    // folder needs checking.
    folders.sort();

    for (folder, bytes) in &folders {
        let is_inside_counted = counted.last().is_some_and(|last| folder.is_within(last));

        if is_inside_counted {
            continue;
        } // End of if is_inside_counted.

        total = total.saturating_add(*bytes);
        counted.push(folder);
    } // End of for folder.

    total
} // End of fn measured_total.

/// The comparable install location and measured bytes of `program`, when it was measured.
fn measured_folder(program: &InstalledProgram) -> Option<(ComparablePath, u64)> {
    let bytes: u64 = program.measured_size.allocated_bytes()?;
    let location: &WidePath = program.install_location.as_ref()?;

    Some((ComparablePath::new(&location.0), bytes))
} // End of fn measured_folder.
