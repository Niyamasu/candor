//! The `candor scan` report: a serializable model built from a scan and its analyses.
//!
//! Every list is sorted from the largest down on the size on disk (allocated bytes) and cut to
//! `--top` rows; totals and counts always cover everything. Messages (issues, limitations,
//! shortcut states) are rendered once here, so the text and JSON outputs say the same thing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use candor_core::storage::aggregate::{
    SizeAccount, SizeBasis, TypeTotal, charged_bytes, drive_usage, folder_breakdown, size_account,
    type_totals,
};
use candor_core::storage::analyses::broken_shortcuts::{ShortcutReport, ShortcutState};
use candor_core::storage::analyses::duplicates::{
    DuplicateGroup, DuplicateReport, DuplicateStatus,
};
use candor_core::storage::analyses::empty_folders::EmptyFoldersReport;
use candor_core::storage::analyses::largest::{RankedNode, largest_files, largest_folders};
use candor_core::storage::analyses::old::{OldFile, OldFilesReport};
use candor_core::storage::issues::{ScanIssue, ScanIssues};
use candor_core::storage::scan::{ScanCounters, ScanOutcome, ScanStatus};
use candor_core::storage::tree::{NodeId, ScanTree};
use candor_os::{Limitation, LimitationSeverity, Message, OsError, VolumeInfo};
use serde::Serialize;

use crate::SCHEMA_VERSION;
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::units::format_date;

/// The basis every ranking uses: the space taken on disk.
pub const RANKING_BASIS: SizeBasis = SizeBasis::Allocated;
/// Shown when a node's path cannot be rebuilt (a bug; never expected).
const UNKNOWN_PATH: &str = "?";
/// Seconds in one day.
const SECONDS_PER_DAY: u64 = 86_400;

/// How a scan, or one analysis, ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// Everything was read (issues may still exist).
    Completed,
    /// Ctrl+C stopped it; the result is partial.
    Cancelled,
    /// The tree reached its capacity; the result is partial.
    Truncated,
} // End of enum RunState.

/// The whole `candor scan` report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScanReport {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Always `"scan"`.
    pub kind: &'static str,
    /// The scanned folder or drive.
    pub target: String,
    /// How the scan ended.
    pub status: RunState,
    /// Always `"allocated"`: lists are ranked by size on disk.
    pub ranked_by: &'static str,
    /// Sizes and counts of everything found.
    pub totals: Totals,
    /// Space per drive (A1).
    pub drives: Vec<DriveRow>,
    /// The target's direct children, largest first (A1).
    pub top_level: Vec<SizeRow>,
    /// The largest folders anywhere under the target (A2).
    pub largest_folders: Vec<SizeRow>,
    /// The largest files (A2).
    pub largest_files: Vec<SizeRow>,
    /// Space per file type (A1).
    pub file_types: Vec<TypeRow>,
    /// Files last written long ago (A3), when asked for.
    pub old_files: Option<OldFilesSection>,
    /// Duplicate files (A4), when asked for.
    pub duplicates: Option<DuplicatesSection>,
    /// Empty folders (A5), when asked for.
    pub empty_folders: Option<EmptyFoldersSection>,
    /// Shortcut check (A6), when asked for.
    pub shortcuts: Option<ShortcutsSection>,
    /// Paths that could not be read completely.
    pub unreadable: IssuesSection,
    /// What this result cannot show, and why.
    pub limitations: Vec<LimitationRow>,
    /// Every file type's totals (not cut to `top` rows), largest first on [`RANKING_BASIS`].
    /// The file-type trends of scheduled scans store them all; never serialized.
    #[serde(skip)]
    pub all_type_totals: Vec<TypeTotal>,
} // End of struct ScanReport.

/// Sizes and counts of everything found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Logical bytes (each file key once).
    pub logical_bytes: u64,
    /// Bytes on disk (each file key once).
    pub allocated_bytes: u64,
    /// Files.
    pub files: u64,
    /// Folders, the target included.
    pub folders: u64,
    /// Links and junctions (never followed).
    pub links: u64,
    /// Cloud placeholders (never read).
    pub cloud_placeholders: u64,
    /// Extra names of hard-linked files, counted once.
    pub hard_link_repeats: u64,
    /// True when something could not be read: totals are "at least".
    pub incomplete: bool,
} // End of struct Totals.

/// One drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriveRow {
    /// The first mount point (for example `C:\`), else the volume id.
    pub mount: String,
    /// The volume label.
    pub label: Option<String>,
    /// The file system name.
    pub file_system: String,
    /// Capacity.
    pub total_bytes: u64,
    /// Used bytes.
    pub used_bytes: u64,
    /// Free bytes.
    pub free_bytes: u64,
} // End of struct DriveRow.

/// One file or folder with its sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SizeRow {
    /// The full path.
    pub path: String,
    /// Logical bytes.
    pub logical_bytes: u64,
    /// Bytes on disk.
    pub allocated_bytes: u64,
    /// True when the sizes are "at least".
    pub incomplete: bool,
} // End of struct SizeRow.

/// One file type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeRow {
    /// The lowercase extension without the dot; empty for none.
    pub extension: String,
    /// Files of this type.
    pub files: u64,
    /// Logical bytes.
    pub logical_bytes: u64,
    /// Bytes on disk.
    pub allocated_bytes: u64,
} // End of struct TypeRow.

/// Old files (A3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OldFilesSection {
    /// The age threshold in days (by last-write time).
    pub min_age_days: u64,
    /// Old files found.
    pub count: u64,
    /// Their logical bytes.
    pub logical_bytes: u64,
    /// Their bytes on disk.
    pub allocated_bytes: u64,
    /// Files with no last-write time.
    pub unknown_time: u64,
    /// The largest old files.
    pub files: Vec<OldFileRow>,
} // End of struct OldFilesSection.

/// One old file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OldFileRow {
    /// The full path.
    pub path: String,
    /// The last-write date (UTC), when after 1970.
    pub last_write: Option<String>,
    /// Whole days since the last write.
    pub age_days: u64,
    /// Logical bytes.
    pub logical_bytes: u64,
    /// Bytes on disk.
    pub allocated_bytes: u64,
} // End of struct OldFileRow.

/// Duplicate files (A4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicatesSection {
    /// The minimum size compared.
    pub min_size: u64,
    /// How the search ended.
    pub status: RunState,
    /// Groups found.
    pub groups_found: u64,
    /// Bytes that all copies but one take.
    pub redundant_bytes: u64,
    /// Content bytes read.
    pub bytes_read: u64,
    /// Cloud-only files not read.
    pub skipped_cloud: u64,
    /// The groups with the most redundant bytes.
    pub groups: Vec<DuplicateRow>,
} // End of struct DuplicatesSection.

/// One group of identical files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicateRow {
    /// The size of each copy.
    pub size: u64,
    /// Bytes that all copies but one take.
    pub redundant_bytes: u64,
    /// The SHA-256 of the content, in hex.
    pub sha256: String,
    /// The copies.
    pub paths: Vec<String>,
} // End of struct DuplicateRow.

/// Empty folders (A5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EmptyFoldersSection {
    /// Empty folders, nested ones included.
    pub count: u64,
    /// Folders whose state is unknown because something under them could not be read.
    pub unknown: u64,
    /// The topmost empty folders.
    pub topmost: Vec<String>,
} // End of struct EmptyFoldersSection.

/// The shortcut check (A6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShortcutsSection {
    /// Shortcuts checked.
    pub checked: u64,
    /// Broken shortcuts.
    pub broken: u64,
    /// True when Ctrl+C stopped the check.
    pub cancelled: bool,
    /// Shortcuts that are not plainly valid, broken ones first.
    pub findings: Vec<ShortcutRow>,
} // End of struct ShortcutsSection.

/// One shortcut that is not plainly valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShortcutRow {
    /// The shortcut file.
    pub path: String,
    /// Its target, when found.
    pub target: Option<String>,
    /// The state's message id.
    pub state: String,
    /// The state, in words.
    pub message: String,
} // End of struct ShortcutRow.

/// Paths that could not be read completely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssuesSection {
    /// All of them.
    pub total: u64,
    /// Counts per kind (message id), sorted by id.
    pub by_kind: BTreeMap<String, u64>,
    /// The first `--top` of them, in the order found.
    pub paths: Vec<IssueRow>,
} // End of struct IssuesSection.

/// One unreadable path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueRow {
    /// The path.
    pub path: String,
    /// The kind's message id.
    pub kind: String,
    /// The OS error code, when there is one.
    pub code: Option<i32>,
    /// The issue, in words.
    pub message: String,
} // End of struct IssueRow.

/// One limitation: what cannot be done, why, and how to enable it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimitationRow {
    /// How much it takes away.
    pub severity: LimitationSeverity,
    /// The message id of "what".
    pub id: String,
    /// What cannot be done.
    pub what: String,
    /// Why.
    pub why: String,
    /// How to enable it, when there is a way.
    pub how_to_enable: Option<String>,
} // End of struct LimitationRow.

/// The duplicate search and its options, when it ran.
#[derive(Debug)]
pub struct DuplicateRun {
    /// The minimum size compared.
    pub min_size: u64,
    /// What it found.
    pub report: DuplicateReport,
} // End of struct DuplicateRun.

/// The old-file analysis and its threshold, when it ran.
#[derive(Debug)]
pub struct OldFilesRun {
    /// The threshold in days.
    pub min_age_days: u64,
    /// What it found.
    pub report: OldFilesReport,
} // End of struct OldFilesRun.

/// Everything a scan command produced, before it becomes a [`ScanReport`].
#[derive(Debug)]
pub struct ScanResults {
    /// The resolved target.
    pub target: PathBuf,
    /// The scan.
    pub outcome: ScanOutcome,
    /// The volume list, or why it could not be read.
    pub volumes: Result<Vec<VolumeInfo>, OsError>,
    /// A3, when asked for.
    pub old_files: Option<OldFilesRun>,
    /// A4, when asked for.
    pub duplicates: Option<DuplicateRun>,
    /// A5, when asked for.
    pub empty_folders: Option<EmptyFoldersReport>,
    /// A6, when asked for.
    pub shortcuts: Option<ShortcutReport>,
    /// Limitations reported by the OS layer's capability answers.
    pub capability_limitations: Vec<Limitation>,
} // End of struct ScanResults.

/// Builds the report, keeping `top` rows per list.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered (a missing id or argument: a bug the
/// tests catch).
pub fn build_scan_report(
    results: &ScanResults,
    top: usize,
    localizer: &Localizer,
) -> Result<ScanReport, CliError> {
    let tree: &ScanTree = &results.outcome.tree;
    let account: SizeAccount = size_account(tree);
    let mut limitations: Vec<LimitationRow> = render_limitations(
        localizer,
        results
            .outcome
            .limitations
            .iter()
            .chain(&results.capability_limitations),
    )?;
    let drives: Vec<DriveRow> = match &results.volumes {
        Ok(volumes) => drive_rows(volumes),
        Err(error) => {
            limitations.push(render_limitation(localizer, &drives_limitation(error))?);
            Vec::new()
        }
    }; // End of match volumes.
    let all_type_totals: Vec<TypeTotal> = type_totals(tree, RANKING_BASIS);

    Ok(ScanReport {
        schema_version: SCHEMA_VERSION,
        kind: "scan",
        target: results.target.display().to_string(),
        status: scan_state(results.outcome.status),
        ranked_by: "allocated",
        totals: totals(&account, &results.outcome.counters),
        drives,
        top_level: top_level_rows(tree, top),
        largest_folders: ranked_rows(tree, &largest_folders(tree, top, RANKING_BASIS)),
        largest_files: ranked_rows(tree, &largest_files(tree, top, RANKING_BASIS)),
        file_types: type_rows(&all_type_totals, top),
        old_files: results
            .old_files
            .as_ref()
            .map(|run| old_files_section(tree, run, top)),
        duplicates: results
            .duplicates
            .as_ref()
            .map(|run| duplicates_section(tree, run, top)),
        empty_folders: results
            .empty_folders
            .as_ref()
            .map(|report| empty_folders_section(tree, report, top)),
        shortcuts: results
            .shortcuts
            .as_ref()
            .map(|report| shortcuts_section(tree, report, top, localizer)),
        unreadable: issues_section(results, top, localizer)?,
        limitations,
        all_type_totals,
    })
} // End of fn build_scan_report.

/// Maps the core's scan status.
fn scan_state(status: ScanStatus) -> RunState {
    match status {
        ScanStatus::Completed => RunState::Completed,
        ScanStatus::Cancelled => RunState::Cancelled,
        // Truncated, and any status a later core adds, is a partial result.
        _ => RunState::Truncated,
    } // End of match status.
} // End of fn scan_state.

/// The totals row.
fn totals(account: &SizeAccount, counters: &ScanCounters) -> Totals {
    Totals {
        logical_bytes: account.logical,
        allocated_bytes: account.allocated,
        files: account.files,
        folders: account.folders,
        links: account.links,
        cloud_placeholders: counters.cloud_placeholders,
        hard_link_repeats: counters.hard_link_repeats,
        incomplete: account.incomplete,
    }
} // End of fn totals.

/// The drive rows, most used first.
fn drive_rows(volumes: &[VolumeInfo]) -> Vec<DriveRow> {
    drive_usage(volumes)
        .into_iter()
        .map(|usage| {
            let mount: String = usage.volume.mount_points.first().map_or_else(
                || usage.volume.id.clone(),
                |path| path.display().to_string(),
            );

            DriveRow {
                mount,
                label: usage.volume.label.clone(),
                file_system: usage.volume.file_system.clone(),
                total_bytes: usage.volume.total_bytes,
                used_bytes: usage.used_bytes,
                free_bytes: usage.volume.free_bytes,
            }
        })
        .collect()
} // End of fn drive_rows.

/// The limitation shown when the drive list could not be read.
fn drives_limitation(error: &OsError) -> Limitation {
    let why = Message::new("cli-limitation-drives-why").with_arg("error", error.to_string());

    Limitation::new(
        Message::new("cli-limitation-drives-what"),
        why,
        LimitationSeverity::Partial,
    )
} // End of fn drives_limitation.

/// The target's direct children, largest first.
fn top_level_rows(tree: &ScanTree, top: usize) -> Vec<SizeRow> {
    let Some(root) = tree.roots().first().copied() else {
        return Vec::new();
    }; // End of let-else root.

    folder_breakdown(tree, root, RANKING_BASIS)
        .into_iter()
        .take(top)
        .map(|entry| SizeRow {
            path: path_text(tree, entry.node),
            logical_bytes: entry.logical,
            allocated_bytes: entry.allocated,
            incomplete: entry.incomplete,
        })
        .collect()
} // End of fn top_level_rows.

/// Rows for ranked nodes, with both sizes.
fn ranked_rows(tree: &ScanTree, ranked: &[RankedNode]) -> Vec<SizeRow> {
    ranked
        .iter()
        .map(|item| size_row(tree, item.node, item.incomplete))
        .collect()
} // End of fn ranked_rows.

/// One node's row with its charged logical and allocated bytes.
fn size_row(tree: &ScanTree, id: NodeId, incomplete: bool) -> SizeRow {
    let (logical_bytes, allocated_bytes): (u64, u64) = tree.node(id).map_or((0, 0), |node| {
        (
            charged_bytes(node, SizeBasis::Logical),
            charged_bytes(node, SizeBasis::Allocated),
        )
    });

    SizeRow {
        path: path_text(tree, id),
        logical_bytes,
        allocated_bytes,
        incomplete,
    }
} // End of fn size_row.

/// The first `top` file-type rows of `totals`.
fn type_rows(totals: &[TypeTotal], top: usize) -> Vec<TypeRow> {
    totals
        .iter()
        .take(top)
        .map(|total| TypeRow {
            extension: total.extension.clone(),
            files: total.files,
            logical_bytes: total.logical,
            allocated_bytes: total.allocated,
        })
        .collect()
} // End of fn type_rows.

/// The old-files section, largest first.
fn old_files_section(tree: &ScanTree, run: &OldFilesRun, top: usize) -> OldFilesSection {
    let mut largest: Vec<&OldFile> = run.report.files.iter().collect();

    largest.sort_by(|left, right| {
        right
            .allocated
            .cmp(&left.allocated)
            .then(right.logical.cmp(&left.logical))
            .then(left.node.index().cmp(&right.node.index()))
    });

    let files: Vec<OldFileRow> = largest
        .into_iter()
        .take(top)
        .map(|file| old_file_row(tree, file))
        .collect();

    OldFilesSection {
        min_age_days: run.min_age_days,
        count: u64::try_from(run.report.files.len()).unwrap_or(u64::MAX),
        logical_bytes: run.report.total_logical,
        allocated_bytes: run.report.total_allocated,
        unknown_time: run.report.unknown_time,
        files,
    }
} // End of fn old_files_section.

/// One old file's row.
fn old_file_row(tree: &ScanTree, file: &OldFile) -> OldFileRow {
    OldFileRow {
        path: path_text(tree, file.node),
        last_write: format_date(file.last_write),
        age_days: file.age.as_secs() / SECONDS_PER_DAY,
        logical_bytes: file.logical,
        allocated_bytes: file.allocated,
    }
} // End of fn old_file_row.

/// The duplicates section, most redundant bytes first.
fn duplicates_section(tree: &ScanTree, run: &DuplicateRun, top: usize) -> DuplicatesSection {
    let report: &DuplicateReport = &run.report;
    let mut groups: Vec<&DuplicateGroup> = report.groups.iter().collect();
    let redundant_bytes: u64 = report
        .groups
        .iter()
        .map(DuplicateGroup::redundant_bytes)
        .fold(0, u64::saturating_add);

    groups.sort_by(|left, right| {
        right
            .redundant_bytes()
            .cmp(&left.redundant_bytes())
            .then(left.digest.cmp(&right.digest))
    });

    let rows: Vec<DuplicateRow> = groups
        .into_iter()
        .take(top)
        .map(|group| duplicate_row(tree, group))
        .collect();
    let is_completed = matches!(report.status, DuplicateStatus::Completed);
    let status: RunState = if is_completed {
        RunState::Completed
    } else {
        RunState::Cancelled
    };

    DuplicatesSection {
        min_size: run.min_size,
        status,
        groups_found: u64::try_from(report.groups.len()).unwrap_or(u64::MAX),
        redundant_bytes,
        bytes_read: report.bytes_read,
        skipped_cloud: report.skipped_cloud,
        groups: rows,
    }
} // End of fn duplicates_section.

/// One duplicate group's row.
fn duplicate_row(tree: &ScanTree, group: &DuplicateGroup) -> DuplicateRow {
    let sha256: String = group
        .digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let paths: Vec<String> = group
        .files
        .iter()
        .map(|node| path_text(tree, *node))
        .collect();

    DuplicateRow {
        size: group.size,
        redundant_bytes: group.redundant_bytes(),
        sha256,
        paths,
    }
} // End of fn duplicate_row.

/// The empty-folders section.
fn empty_folders_section(
    tree: &ScanTree,
    report: &EmptyFoldersReport,
    top: usize,
) -> EmptyFoldersSection {
    EmptyFoldersSection {
        count: report.empty_count,
        unknown: report.unknown_count,
        topmost: report
            .topmost
            .iter()
            .take(top)
            .map(|node| path_text(tree, *node))
            .collect(),
    }
} // End of fn empty_folders_section.

/// The shortcut section: every shortcut that is not plainly valid, broken ones first.
fn shortcuts_section(
    tree: &ScanTree,
    report: &ShortcutReport,
    top: usize,
    localizer: &Localizer,
) -> ShortcutsSection {
    let broken = report.broken().count();
    let mut not_valid: Vec<ShortcutRow> = report
        .shortcuts
        .iter()
        .filter(|finding| !matches!(finding.state, ShortcutState::Valid))
        .map(|finding| {
            let state: &str = finding.state.message_id();

            ShortcutRow {
                path: path_text(tree, finding.node),
                target: finding.target.as_deref().map(display_path),
                state: state.to_owned(),
                message: localizer.text(state),
            }
        })
        .collect();

    not_valid.sort_by_key(|row| !is_broken_state(&row.state));
    not_valid.truncate(top);

    ShortcutsSection {
        checked: u64::try_from(report.shortcuts.len()).unwrap_or(u64::MAX),
        broken: u64::try_from(broken).unwrap_or(u64::MAX),
        cancelled: report.cancelled,
        findings: not_valid,
    }
} // End of fn shortcuts_section.

/// True for the broken state's message id.
fn is_broken_state(state: &str) -> bool {
    state == ShortcutState::Broken.message_id()
} // End of fn is_broken_state.

/// Every unreadable path from the scan and the analyses that read content.
fn issues_section(
    results: &ScanResults,
    top: usize,
    localizer: &Localizer,
) -> Result<IssuesSection, CliError> {
    let sources: Vec<&ScanIssues> = issue_sources(results);
    let all = sources.iter().flat_map(|issues| issues.iter());
    let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut total: u64 = 0;

    for issue in all.clone() {
        let count: &mut u64 = by_kind
            .entry(issue.kind().message_id().to_owned())
            .or_insert(0);

        *count = count.saturating_add(1);
        total = total.saturating_add(1);
    } // End of for issue.

    let paths: Vec<IssueRow> = all
        .take(top)
        .map(|issue| issue_row(issue, localizer))
        .collect::<Result<Vec<IssueRow>, CliError>>()?;

    Ok(IssuesSection {
        total,
        by_kind,
        paths,
    })
} // End of fn issues_section.

/// The issue lists of the scan and of the analyses that ran.
fn issue_sources(results: &ScanResults) -> Vec<&ScanIssues> {
    let mut sources: Vec<&ScanIssues> = vec![&results.outcome.issues];

    if let Some(run) = &results.duplicates {
        sources.push(&run.report.issues);
    } // End of if let duplicates.

    if let Some(report) = &results.shortcuts {
        sources.push(&report.issues);
    } // End of if let shortcuts.

    sources
} // End of fn issue_sources.

/// One issue's row.
fn issue_row(issue: &ScanIssue, localizer: &Localizer) -> Result<IssueRow, CliError> {
    let message: String = localizer.format(&issue.message())?;

    Ok(IssueRow {
        path: issue.path().display().to_string(),
        kind: issue.kind().message_id().to_owned(),
        code: issue.code(),
        message,
    })
} // End of fn issue_row.

/// Renders limitations, dropping exact repeats (several capabilities can share one).
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_limitations<'a>(
    localizer: &Localizer,
    limitations: impl IntoIterator<Item = &'a Limitation>,
) -> Result<Vec<LimitationRow>, CliError> {
    let mut rows: Vec<LimitationRow> = Vec::new();

    for limitation in limitations {
        let row: LimitationRow = render_limitation(localizer, limitation)?;
        let is_new = !rows.contains(&row);

        if is_new {
            rows.push(row);
        } // End of if is_new.
    } // End of for limitation.

    Ok(rows)
} // End of fn render_limitations.

/// Renders one limitation.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_limitation(
    localizer: &Localizer,
    limitation: &Limitation,
) -> Result<LimitationRow, CliError> {
    let text = localizer.format_limitation(limitation)?;

    Ok(LimitationRow {
        severity: limitation.severity(),
        id: limitation.what().id().to_owned(),
        what: text.what,
        why: text.why,
        how_to_enable: text.how_to_enable,
    })
} // End of fn render_limitation.

/// A node's full path as text.
fn path_text(tree: &ScanTree, id: NodeId) -> String {
    tree.path(id)
        .map_or_else(|| UNKNOWN_PATH.to_owned(), |path| display_path(&path))
} // End of fn path_text.

/// A path as text (invalid UTF-16 shown with replacement characters).
fn display_path(path: &Path) -> String {
    path.display().to_string()
} // End of fn display_path.
