//! The leftover heuristic (PLAN.md E.1 "Leftovers"): folders directly under Program Files (both),
//! ProgramData, %APPDATA% and %LOCALAPPDATA% that match no installed product's name, publisher
//! or install location and hold no running image. Every finding is **Review**, never
//! pre-selected, and goes to the Phase 2 cleaning plan and quarantine; registry leftovers are
//! not looked for (rule 10: no "registry fixing").
//!
//! The heuristic prefers missing a leftover to flagging a folder that belongs to something
//! installed: a folder name shorter than [`MIN_KEY_UNITS`] letters or digits, or one of the
//! shared vendor and system folders, is never a candidate.

use std::path::{Path, PathBuf};

use candor_os::{
    CancelToken, EntryKind, EntryMetadata, FileKey, FileTime, InUseProbe, Limitation,
    LimitationSeverity, Message, OsError, ProcessSample, ResourceProbe, VolumeSource,
};
use candor_rules::{RiskLevel, RuleSetHash};
use serde::{Deserialize, Serialize};

use super::SoftwareError;
use super::measure::FolderMeasurer;
use super::model::{InstalledProgram, MeasuredSize, SoftwareInventory, WidePath};
use super::text::{contains_units, fold_path, is_within_folded, name_key, os_units};
use crate::cleaning::matcher::measure_folder_now;
use crate::cleaning::path_compare::ComparablePath;
use crate::cleaning::{
    CleanupPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION, PlanAction, PlanId, PlanItem, PlanSkip,
    PlanTotals, RuleRef, SkipReason, risk_index,
};

/// The shortest folder name key (letters and digits) the heuristic judges.
pub const MIN_KEY_UNITS: usize = 3;

/// The rule id every leftover plan line carries (no rule file: the heuristic is code).
pub const LEFTOVER_RULE_ID: &str = "candor.software.leftover";

/// The heuristic's version, part of every plan line's rule reference.
const LEFTOVER_RULE_VERSION: &str = "1";

/// The pseudo rule set the heuristic belongs to.
const LEFTOVER_RULESET_ID: &str = "candor-software-heuristics";

/// Folder name keys (see [`name_key`]) that start a shared vendor or system folder: never a
/// candidate.
const SHARED_PREFIXES: [&str; 12] = [
    "microsoft",
    "windows",
    "commonfiles",
    "internetexplorer",
    "packages",
    "packagecache",
    "temp",
    "dotnet",
    "referenceassemblies",
    "msbuild",
    "uninstallinformation",
    "candor",
];

/// Where a leftover root is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeftoverRootKind {
    /// `Program Files` or `Program Files (x86)`; writable only by administrators.
    ProgramFiles,
    /// `ProgramData`; writable only by administrators for most folders.
    ProgramData,
    /// `%APPDATA%`.
    RoamingAppData,
    /// `%LOCALAPPDATA%`.
    LocalAppData,
} // End of enum LeftoverRootKind.

impl LeftoverRootKind {
    /// True for the machine-wide roots whose folders the Phase 2 route cannot quarantine.
    #[must_use]
    pub fn needs_helper(self) -> bool {
        matches!(self, Self::ProgramFiles | Self::ProgramData)
    } // End of fn needs_helper.

    /// The Fluent selector key.
    fn key(self) -> &'static str {
        match self {
            Self::ProgramFiles => "program-files",
            Self::ProgramData => "program-data",
            Self::RoamingAppData => "roaming-app-data",
            Self::LocalAppData => "local-app-data",
        } // End of match self.
    } // End of fn key.
} // End of impl LeftoverRootKind.

/// One root folder to look under (injected, so tests use sandbox trees).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftoverRoot {
    /// The folder.
    pub path: PathBuf,
    /// What it is.
    pub kind: LeftoverRootKind,
} // End of struct LeftoverRoot.

/// What the leftover search reads.
pub struct LeftoverDeps<'a> {
    /// Directory listings and the scanner's source.
    pub volume: &'a dyn VolumeSource,
    /// Whether a process holds the folder.
    pub in_use: &'a dyn InUseProbe,
    /// The running processes and their image paths.
    pub processes: &'a dyn ResourceProbe,
    /// Stops the search.
    pub cancel: &'a CancelToken,
} // End of struct LeftoverDeps.

/// One folder no installed product claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverCandidate {
    /// The folder.
    pub path: WidePath,
    /// The root it is under.
    pub root: LeftoverRootKind,
    /// The folder's file key, when the listing gave one.
    pub file_key: Option<FileKey>,
    /// The sum of the logical sizes inside.
    pub logical_bytes: u64,
    /// The allocated size from the scanner, when measured.
    pub allocated_bytes: Option<u64>,
    /// The newest last-write time of the folder and everything inside.
    pub newest_write: Option<FileTime>,
    /// Why the folder cannot be acted on (a link, placeholder or unreadable entry inside).
    pub blocked: Option<SkipReason>,
    /// Always [`RiskLevel::Review`].
    pub risk: RiskLevel,
    /// Always false.
    pub preselected: bool,
} // End of struct LeftoverCandidate.

/// The search's result.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct LeftoverScan {
    /// The candidates, in root then name order.
    pub candidates: Vec<LeftoverCandidate>,
    /// Folders an installed product claims.
    pub claimed: u64,
    /// Folders holding a running image or held open.
    pub in_use: u64,
    /// What could not be read.
    pub limitations: Vec<Limitation>,
} // End of struct LeftoverScan.

/// What installed programs claim, folded once.
struct Claims {
    /// Name and publisher keys of at least [`MIN_KEY_UNITS`] units.
    keys: Vec<Vec<u16>>,
    /// Folded install locations.
    locations: Vec<Vec<u16>>,
} // End of struct Claims.

impl Claims {
    /// The claims of every program in `inventory`.
    fn of(inventory: &SoftwareInventory) -> Self {
        let mut keys: Vec<Vec<u16>> = Vec::with_capacity(inventory.programs.len() * 2);
        let mut locations: Vec<Vec<u16>> = Vec::with_capacity(inventory.programs.len());

        for program in &inventory.programs {
            keys.extend(program_keys(program));

            if let Some(location) = &program.install_location {
                locations.push(fold_path(&os_units(location.0.as_os_str())));
            } // End of if let location.
        } // End of for program.

        Self { keys, locations }
    } // End of fn of.

    /// True when a product claims the folder (or the folder cannot be judged).
    fn claims(&self, folder: &[u16], folder_key: &[u16]) -> bool {
        let is_too_short = folder_key.len() < MIN_KEY_UNITS;
        let is_shared = is_shared_folder(folder_key);
        let is_location = self.locations.iter().any(|location| {
            is_within_folded(folder, location) || is_within_folded(location, folder)
        });
        let is_named = self
            .keys
            .iter()
            .any(|key| contains_units(key, folder_key) || contains_units(folder_key, key));

        is_too_short || is_shared || is_location || is_named
    } // End of fn claims.
} // End of impl Claims.

/// The name and publisher keys of `program` that are long enough to compare.
fn program_keys(program: &InstalledProgram) -> Vec<Vec<u16>> {
    let name: Vec<u16> = name_key(program.name.units());
    let publisher: Option<Vec<u16>> = program
        .publisher
        .as_ref()
        .map(|publisher| name_key(publisher.units()));

    std::iter::once(name)
        .chain(publisher)
        .filter(|key| key.len() >= MIN_KEY_UNITS)
        .collect()
} // End of fn program_keys.

/// True when `key` starts with a shared vendor or system folder key.
fn is_shared_folder(key: &[u16]) -> bool {
    SHARED_PREFIXES.iter().any(|prefix| {
        let prefix_units: Vec<u16> = prefix.encode_utf16().collect();

        key.starts_with(&prefix_units)
    })
} // End of fn is_shared_folder.

/// Looks for leftover folders directly under each root.
///
/// Read-only: listings, the scanner and the in-use probe. A root that cannot be listed adds a
/// limitation; when the process list cannot be read nothing is reported as a leftover (the
/// "no running image" test cannot be shown).
///
/// # Errors
///
/// [`SoftwareError::Cancelled`] when `deps.cancel` fired, [`SoftwareError::Measure`] when the
/// scanner failed.
pub fn find_leftovers(
    deps: &LeftoverDeps<'_>,
    inventory: &SoftwareInventory,
    roots: &[LeftoverRoot],
) -> Result<LeftoverScan, SoftwareError> {
    let mut result = LeftoverScan::default();
    let Some(running) = running_images(deps, &mut result.limitations)? else {
        return Ok(result);
    }; // End of let-else running.
    let claims = Claims::of(inventory);
    let mut measurer = FolderMeasurer::new(deps.volume, deps.cancel);

    for root in roots {
        check_cancel(deps.cancel)?;
        let entries: Vec<EntryMetadata> = list_root(deps, root, &mut result.limitations)?;

        for entry in entries {
            let folder: PathBuf = root.path.join(&entry.name);
            let verdict: Verdict = judge(deps, &claims, &running, &folder, &entry)?;

            match verdict {
                Verdict::NotAFolder => {}
                Verdict::Claimed => result.claimed += 1,
                Verdict::InUse => result.in_use += 1,
                Verdict::Candidate => {
                    let candidate: LeftoverCandidate =
                        candidate_of(deps, &mut measurer, root.kind, folder, &entry)?;

                    result.candidates.push(candidate);
                }
            } // End of match verdict.
        } // End of for entry.
    } // End of for root.

    Ok(result)
} // End of fn find_leftovers.

/// The folded image paths of the running processes; `None` (with a limitation) when they
/// cannot be listed.
fn running_images(
    deps: &LeftoverDeps<'_>,
    limitations: &mut Vec<Limitation>,
) -> Result<Option<Vec<Vec<u16>>>, SoftwareError> {
    match deps.processes.processes(deps.cancel) {
        Ok(samples) => Ok(Some(folded_images(&samples))),
        Err(error) if error.is_cancelled() => Err(SoftwareError::Cancelled),
        Err(error) => {
            limitations.push(os_limitation(
                "software-leftovers-processes-unknown",
                &error,
            ));
            Ok(None)
        }
    } // End of match processes.
} // End of fn running_images.

/// The folded image paths of `samples`.
fn folded_images(samples: &[ProcessSample]) -> Vec<Vec<u16>> {
    samples
        .iter()
        .filter_map(|sample| sample.info.image_path.as_ref())
        .map(|path| fold_path(&os_units(path.as_os_str())))
        .collect()
} // End of fn folded_images.

/// The entries of one root, sorted by name; an unreadable root adds a limitation.
fn list_root(
    deps: &LeftoverDeps<'_>,
    root: &LeftoverRoot,
    limitations: &mut Vec<Limitation>,
) -> Result<Vec<EntryMetadata>, SoftwareError> {
    match deps.volume.read_dir(&root.path, deps.cancel) {
        Ok(listing) => {
            let mut entries: Vec<EntryMetadata> = listing.entries;

            entries.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(entries)
        }
        Err(error) if error.is_cancelled() => Err(SoftwareError::Cancelled),
        Err(error) => {
            let message: Message = Message::new("software-leftovers-root-unreadable")
                .with_arg("root", root.kind.key().to_owned());

            limitations.push(Limitation::new(
                message,
                error_message(&error),
                LimitationSeverity::Partial,
            ));
            Ok(Vec::new())
        }
    } // End of match read_dir.
} // End of fn list_root.

/// What the heuristic decided for one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// A file, link, junction or placeholder: never looked into.
    NotAFolder,
    /// A product claims it, or it cannot be judged.
    Claimed,
    /// It holds a running image or a process holds it.
    InUse,
    /// A leftover candidate.
    Candidate,
} // End of enum Verdict.

/// Judges one root entry.
fn judge(
    deps: &LeftoverDeps<'_>,
    claims: &Claims,
    running: &[Vec<u16>],
    folder: &Path,
    entry: &EntryMetadata,
) -> Result<Verdict, SoftwareError> {
    'done: {
        let is_plain_folder = entry.kind() == EntryKind::Directory;

        if !is_plain_folder {
            break 'done Ok(Verdict::NotAFolder);
        } // End of if not is_plain_folder.

        let folded: Vec<u16> = fold_path(&os_units(folder.as_os_str()));
        let key: Vec<u16> = name_key(&os_units(&entry.name));
        let is_claimed = claims.claims(&folded, &key);

        if is_claimed {
            break 'done Ok(Verdict::Claimed);
        } // End of if is_claimed.

        let holds_running_image = running.iter().any(|image| is_within_folded(image, &folded));

        if holds_running_image {
            break 'done Ok(Verdict::InUse);
        } // End of if holds_running_image.

        match deps.in_use.users_of(folder, deps.cancel) {
            Ok(users) if users.is_empty() => Ok(Verdict::Candidate),
            Ok(_) => Ok(Verdict::InUse),
            Err(error) if error.is_cancelled() => Err(SoftwareError::Cancelled),
            // "Not in use" could not be shown, so the folder is not offered.
            Err(_) => Ok(Verdict::InUse),
        } // End of match users_of.
    } // End of block 'done.
} // End of fn judge.

/// Measures a candidate folder.
fn candidate_of(
    deps: &LeftoverDeps<'_>,
    measurer: &mut FolderMeasurer<'_>,
    root: LeftoverRootKind,
    folder: PathBuf,
    entry: &EntryMetadata,
) -> Result<LeftoverCandidate, SoftwareError> {
    let content = measure_folder_now(deps.volume, &folder, entry.times.last_write, deps.cancel)
        .map_err(|_| SoftwareError::Cancelled)?;
    let measured: MeasuredSize = measurer.measure(Some(&folder))?;

    Ok(LeftoverCandidate {
        path: WidePath(folder),
        root,
        file_key: entry.file_key,
        logical_bytes: content.logical,
        allocated_bytes: measured.allocated_bytes(),
        newest_write: content.newest,
        blocked: content.blocked,
        risk: RiskLevel::Review,
        preselected: false,
    })
} // End of fn candidate_of.

/// Fails with [`SoftwareError::Cancelled`] once `cancel` fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), SoftwareError> {
    cancel.check().map_err(|_| SoftwareError::Cancelled)
} // End of fn check_cancel.

/// A limitation whose `why` is the OS error.
fn os_limitation(what_id: &'static str, error: &OsError) -> Limitation {
    Limitation::new(
        Message::new(what_id),
        error_message(error),
        LimitationSeverity::Partial,
    )
} // End of fn os_limitation.

/// The message of an OS error.
fn error_message(error: &OsError) -> Message {
    candor_os::ToMessage::to_message(error)
} // End of fn error_message.

/// Builds the Phase 2 cleanup plan of `scan`'s candidates.
///
/// Every line is Review and not pre-selected. User-profile folders (%APPDATA%,
/// %LOCALAPPDATA%) are quarantined with a manifest. Program Files and ProgramData folders are
/// report-only: the Phase 2 executor refuses protected paths and has no elevated quarantine
/// route, so they are listed with the reason and never touched. A blocked folder (link,
/// placeholder or unreadable entry inside) or one without a file key is a skip line.
#[must_use]
pub fn leftover_cleanup_plan(
    scan: &LeftoverScan,
    id: PlanId,
    now: FileTime,
    quarantine_root: Option<&Path>,
) -> CleanupPlan {
    let rule: RuleRef = leftover_rule();
    let mut items: Vec<PlanItem> = Vec::with_capacity(scan.candidates.len());
    let mut skipped: Vec<PlanSkip> = Vec::new();

    for candidate in &scan.candidates {
        match skip_reason(candidate) {
            Some(reason) => skipped.push(PlanSkip {
                path: candidate.path.0.clone(),
                rule_id: LEFTOVER_RULE_ID.to_owned(),
                reason,
            }),
            None => {
                let item_id = ItemId(u32::try_from(items.len()).unwrap_or(u32::MAX));

                items.push(plan_item(item_id, candidate, &rule));
            }
        } // End of match skip_reason.
    } // End of for candidate.

    let totals: PlanTotals = plan_totals(&items, quarantine_root);
    let mut limitations: Vec<Limitation> = scan.limitations.clone();
    let has_helper_lines = items
        .iter()
        .any(|item| item.action == PlanAction::ReportOnly);

    if has_helper_lines {
        limitations.push(Limitation::new(
            Message::new("software-leftovers-helper-what"),
            Message::new("software-leftovers-helper-why"),
            LimitationSeverity::Partial,
        ));
    } // End of if has_helper_lines.

    CleanupPlan {
        schema_version: PLAN_SCHEMA_VERSION,
        id,
        created_at: now,
        items,
        skipped,
        totals,
        limitations,
    }
} // End of fn leftover_cleanup_plan.

/// Why a candidate becomes a skip line, if it does.
fn skip_reason(candidate: &LeftoverCandidate) -> Option<SkipReason> {
    let has_no_key = candidate.file_key.is_none();

    match candidate.blocked {
        Some(reason) => Some(reason),
        None if has_no_key => Some(SkipReason::Unreadable),
        None => None,
    } // End of match blocked.
} // End of fn skip_reason.

/// One plan line.
fn plan_item(id: ItemId, candidate: &LeftoverCandidate, rule: &RuleRef) -> PlanItem {
    let needs_helper = candidate.root.needs_helper();
    let action: PlanAction = if needs_helper {
        PlanAction::ReportOnly
    } else {
        PlanAction::Quarantine
    }; // End of if needs_helper.
    let reason_id: &'static str = if needs_helper {
        "software-leftover-reason-needs-helper"
    } else {
        "software-leftover-reason"
    }; // End of if needs_helper.
    let reason: Message = Message::new(reason_id).with_arg("root", candidate.root.key().to_owned());
    let allocated: u64 = candidate.allocated_bytes.unwrap_or(candidate.logical_bytes);

    PlanItem {
        id,
        path: candidate.path.0.clone(),
        file_key: candidate.file_key,
        kind: ItemKind::Directory,
        logical_size: candidate.logical_bytes,
        allocated_size: allocated,
        last_write: candidate.newest_write,
        link_count: 1,
        reason,
        risk: RiskLevel::Review,
        action,
        rule: rule.clone(),
        cloud_warning: None,
        preselected: false,
    }
} // End of fn plan_item.

/// The rule reference of the heuristic.
fn leftover_rule() -> RuleRef {
    let identity: String =
        format!("{LEFTOVER_RULESET_ID}/{LEFTOVER_RULE_ID}/{LEFTOVER_RULE_VERSION}");

    RuleRef {
        rule_id: LEFTOVER_RULE_ID.to_owned(),
        rule_version: LEFTOVER_RULE_VERSION.to_owned(),
        ruleset_id: LEFTOVER_RULESET_ID.to_owned(),
        ruleset_version: env!("CARGO_PKG_VERSION").to_owned(),
        ruleset_hash: RuleSetHash::of_bytes(identity.as_bytes()),
    }
} // End of fn leftover_rule.

/// Totals over the actionable lines; same-volume quarantine frees nothing until purge.
fn plan_totals(items: &[PlanItem], quarantine_root: Option<&Path>) -> PlanTotals {
    let store: Option<ComparablePath> = quarantine_root.map(ComparablePath::new);
    let mut totals = PlanTotals::default();

    for item in items
        .iter()
        .filter(|item| item.action != PlanAction::ReportOnly)
    {
        let index: usize = risk_index(item.risk);
        let is_same_volume = store
            .as_ref()
            .is_none_or(|root| ComparablePath::new(&item.path).same_volume(root));

        if let Some(count) = totals.items.get_mut(index) {
            *count = count.saturating_add(1);
        } // End of if let count.

        if let Some(bytes) = totals.allocated_bytes.get_mut(index) {
            *bytes = bytes.saturating_add(item.allocated_size);
        } // End of if let bytes.

        if is_same_volume {
            totals.quarantine_bytes_freed_only_after_purge = totals
                .quarantine_bytes_freed_only_after_purge
                .saturating_add(item.allocated_size);
        } // End of if is_same_volume.
    } // End of for item.

    totals
} // End of fn plan_totals.
