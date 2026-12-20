//! The text rendering of a [`ScanReport`]: sections from the largest down, each size shown
//! as logical and on disk, then unreadable paths and limitations.

use candor_os::{Message, MessageArg};

use crate::error::CliError;
use crate::i18n::Localizer;
use crate::scan_report::{
    DriveRow, DuplicatesSection, EmptyFoldersSection, IssuesSection, LimitationRow,
    OldFilesSection, RunState, ScanReport, ShortcutsSection, SizeRow, Totals, TypeRow,
};
use crate::units::{format_bytes, format_count};

/// Width of a size column.
const SIZE_WIDTH: usize = 12;
/// Width of a count column.
const COUNT_WIDTH: usize = 10;
/// Width of the drive and type name columns.
const NAME_WIDTH: usize = 12;
/// Marks a size that is "at least" this much.
const INCOMPLETE_MARK: &str = "+";

/// A text being built, line by line.
#[derive(Debug, Default)]
pub struct TextOut {
    text: String,
} // End of struct TextOut.

impl TextOut {
    /// Appends one line.
    pub fn line(&mut self, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
    } // End of fn line.

    /// Appends an empty line and a section heading.
    pub fn heading(&mut self, heading: &str) {
        self.text.push('\n');
        self.line(heading);
    } // End of fn heading.

    /// The text built so far.
    #[must_use]
    pub fn into_text(self) -> String {
        self.text
    } // End of fn into_text.
} // End of impl TextOut.

/// Renders a message with `(name, text)` arguments.
///
/// # Errors
///
/// [`CliError::I18n`] when the id or an argument is missing.
pub fn say(
    localizer: &Localizer,
    id: &'static str,
    args: &[(&'static str, String)],
) -> Result<String, CliError> {
    let message: Message = args
        .iter()
        .fold(Message::new(id), |message, (name, value)| {
            message.with_arg(*name, MessageArg::Text(value.clone()))
        });

    Ok(localizer.format(&message)?)
} // End of fn say.

/// Renders the whole scan report as text.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_scan(report: &ScanReport, localizer: &Localizer) -> Result<String, CliError> {
    let mut out = TextOut::default();

    write_summary(&mut out, report, localizer)?;
    write_drives(&mut out, &report.drives, localizer)?;
    write_size_rows(
        &mut out,
        &report.top_level,
        &say(
            localizer,
            "cli-scan-heading-top-level",
            &[("target", report.target.clone())],
        )?,
        localizer,
    )?;
    write_size_rows(
        &mut out,
        &report.largest_folders,
        &localizer.text("cli-scan-heading-largest-folders"),
        localizer,
    )?;
    write_size_rows(
        &mut out,
        &report.largest_files,
        &localizer.text("cli-scan-heading-largest-files"),
        localizer,
    )?;
    write_types(&mut out, &report.file_types, localizer)?;

    if let Some(section) = &report.old_files {
        write_old_files(&mut out, section, localizer)?;
    } // End of if let old_files.

    if let Some(section) = &report.duplicates {
        write_duplicates(&mut out, section, localizer)?;
    } // End of if let duplicates.

    if let Some(section) = &report.empty_folders {
        write_empty_folders(&mut out, section, localizer)?;
    } // End of if let empty_folders.

    if let Some(section) = &report.shortcuts {
        write_shortcuts(&mut out, section, localizer)?;
    } // End of if let shortcuts.

    write_issues(&mut out, &report.unreadable, localizer)?;
    write_limitations(&mut out, &report.limitations, localizer)?;

    Ok(out.into_text())
} // End of fn render_scan.

/// The title, the status and the totals.
fn write_summary(
    out: &mut TextOut,
    report: &ScanReport,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.line(&say(
        localizer,
        "cli-scan-title",
        &[("target", report.target.clone())],
    )?);
    out.line(&localizer.text(status_id(report.status)));
    write_totals(out, &report.totals, localizer)
} // End of fn write_summary.

/// The message id of a scan status.
fn status_id(status: RunState) -> &'static str {
    match status {
        RunState::Completed => "cli-scan-status-completed",
        RunState::Cancelled => "cli-scan-status-cancelled",
        RunState::Truncated => "cli-scan-status-truncated",
    } // End of match status.
} // End of fn status_id.

/// The totals lines.
fn write_totals(out: &mut TextOut, totals: &Totals, localizer: &Localizer) -> Result<(), CliError> {
    out.line(&say(
        localizer,
        "cli-scan-totals",
        &[
            ("files", format_count(totals.files)),
            ("folders", format_count(totals.folders)),
            ("logical", format_bytes(totals.logical_bytes)),
            ("allocated", format_bytes(totals.allocated_bytes)),
        ],
    )?);
    out.line(&say(
        localizer,
        "cli-scan-totals-skipped",
        &[
            ("links", format_count(totals.links)),
            ("cloud", format_count(totals.cloud_placeholders)),
            ("repeats", format_count(totals.hard_link_repeats)),
        ],
    )?);

    if totals.incomplete {
        out.line(&localizer.text("cli-scan-incomplete-note"));
    } // End of if incomplete.

    Ok(())
} // End of fn write_totals.

/// The drive table.
fn write_drives(
    out: &mut TextOut,
    drives: &[DriveRow],
    localizer: &Localizer,
) -> Result<(), CliError> {
    let has_rows = !drives.is_empty();

    if has_rows {
        out.heading(&localizer.text("cli-scan-heading-drives"));
        out.line(&format!(
            "  {:<NAME_WIDTH$}{:<NAME_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}  {}",
            localizer.text("cli-column-drive"),
            localizer.text("cli-column-file-system"),
            localizer.text("cli-column-used"),
            localizer.text("cli-column-free"),
            localizer.text("cli-column-total"),
            localizer.text("cli-column-label"),
        ));

        for drive in drives {
            out.line(&format!(
                "  {:<NAME_WIDTH$}{:<NAME_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}  {}",
                drive.mount,
                drive.file_system,
                format_bytes(drive.used_bytes),
                format_bytes(drive.free_bytes),
                format_bytes(drive.total_bytes),
                drive.label.as_deref().unwrap_or_default(),
            ));
        } // End of for drive.
    } // End of if has_rows.

    Ok(())
} // End of fn write_drives.

/// A heading and a table of sizes, or a "nothing found" line.
fn write_size_rows(
    out: &mut TextOut,
    rows: &[SizeRow],
    heading: &str,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(heading);

    let is_empty = rows.is_empty();

    if is_empty {
        out.line(&localizer.text("cli-scan-nothing-found"));
    } else {
        out.line(&size_header(localizer));

        for row in rows {
            out.line(&size_line(
                row.logical_bytes,
                row.allocated_bytes,
                row.incomplete,
                &row.path,
            ));
        } // End of for row.
    } // End of if is_empty.

    Ok(())
} // End of fn write_size_rows.

/// The header of a size table.
fn size_header(localizer: &Localizer) -> String {
    format!(
        "  {:>SIZE_WIDTH$}{:>SIZE_WIDTH$}  {}",
        localizer.text("cli-column-logical"),
        localizer.text("cli-column-on-disk"),
        localizer.text("cli-column-path"),
    )
} // End of fn size_header.

/// One line of a size table; `+` marks sizes that are "at least".
fn size_line(logical: u64, allocated: u64, incomplete: bool, path: &str) -> String {
    let mark: &str = if incomplete { INCOMPLETE_MARK } else { "" };
    let logical_text: String = format!("{}{mark}", format_bytes(logical));
    let allocated_text: String = format!("{}{mark}", format_bytes(allocated));

    format!("  {logical_text:>SIZE_WIDTH$}{allocated_text:>SIZE_WIDTH$}  {path}")
} // End of fn size_line.

/// The file-type table.
fn write_types(
    out: &mut TextOut,
    types: &[TypeRow],
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-scan-heading-types"));

    let is_empty = types.is_empty();

    if is_empty {
        out.line(&localizer.text("cli-scan-nothing-found"));
    } else {
        out.line(&format!(
            "  {:<NAME_WIDTH$}{:>COUNT_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}",
            localizer.text("cli-column-type"),
            localizer.text("cli-column-files"),
            localizer.text("cli-column-logical"),
            localizer.text("cli-column-on-disk"),
        ));

        for row in types {
            let has_extension = !row.extension.is_empty();
            let name: String = if has_extension {
                format!(".{}", row.extension)
            } else {
                localizer.text("cli-scan-no-extension")
            };

            out.line(&format!(
                "  {name:<NAME_WIDTH$}{:>COUNT_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}",
                format_count(row.files),
                format_bytes(row.logical_bytes),
                format_bytes(row.allocated_bytes),
            ));
        } // End of for row.
    } // End of if is_empty.

    Ok(())
} // End of fn write_types.

/// The old-files section.
fn write_old_files(
    out: &mut TextOut,
    section: &OldFilesSection,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&say(
        localizer,
        "cli-scan-heading-old",
        &[("days", format_count(section.min_age_days))],
    )?);
    out.line(&say(
        localizer,
        "cli-scan-old-summary",
        &[
            ("count", format_count(section.count)),
            ("logical", format_bytes(section.logical_bytes)),
            ("allocated", format_bytes(section.allocated_bytes)),
            ("unknown", format_count(section.unknown_time)),
        ],
    )?);

    let has_rows = !section.files.is_empty();

    if has_rows {
        out.line(&format!(
            "  {:<NAME_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}  {}",
            localizer.text("cli-column-last-write"),
            localizer.text("cli-column-logical"),
            localizer.text("cli-column-on-disk"),
            localizer.text("cli-column-path"),
        ));

        for file in &section.files {
            let date: &str = file.last_write.as_deref().unwrap_or("?");

            out.line(&format!(
                "  {date:<NAME_WIDTH$}{:>SIZE_WIDTH$}{:>SIZE_WIDTH$}  {}",
                format_bytes(file.logical_bytes),
                format_bytes(file.allocated_bytes),
                file.path,
            ));
        } // End of for file.
    } // End of if has_rows.

    Ok(())
} // End of fn write_old_files.

/// The duplicates section.
fn write_duplicates(
    out: &mut TextOut,
    section: &DuplicatesSection,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&say(
        localizer,
        "cli-scan-heading-duplicates",
        &[("size", format_bytes(section.min_size))],
    )?);
    out.line(&say(
        localizer,
        "cli-scan-duplicates-summary",
        &[
            ("groups", format_count(section.groups_found)),
            ("redundant", format_bytes(section.redundant_bytes)),
            ("read", format_bytes(section.bytes_read)),
        ],
    )?);

    let has_cloud = section.skipped_cloud > 0;

    if has_cloud {
        out.line(&say(
            localizer,
            "cli-scan-duplicates-cloud",
            &[("count", format_count(section.skipped_cloud))],
        )?);
    } // End of if has_cloud.

    let is_cancelled = section.status == RunState::Cancelled;

    if is_cancelled {
        out.line(&localizer.text("cli-scan-duplicates-cancelled"));
    } // End of if is_cancelled.

    for group in &section.groups {
        let group_text: String = say(
            localizer,
            "cli-scan-duplicate-group",
            &[
                (
                    "copies",
                    format_count(u64::try_from(group.paths.len()).unwrap_or(u64::MAX)),
                ),
                ("size", format_bytes(group.size)),
                ("redundant", format_bytes(group.redundant_bytes)),
            ],
        )?;

        out.line(&format!("  {group_text}"));

        for path in &group.paths {
            out.line(&format!("      {path}"));
        } // End of for path.
    } // End of for group.

    Ok(())
} // End of fn write_duplicates.

/// The empty-folders section.
fn write_empty_folders(
    out: &mut TextOut,
    section: &EmptyFoldersSection,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-scan-heading-empty"));
    out.line(&say(
        localizer,
        "cli-scan-empty-summary",
        &[
            ("count", format_count(section.count)),
            ("unknown", format_count(section.unknown)),
        ],
    )?);

    for path in &section.topmost {
        out.line(&format!("  {path}"));
    } // End of for path.

    Ok(())
} // End of fn write_empty_folders.

/// The shortcut section.
fn write_shortcuts(
    out: &mut TextOut,
    section: &ShortcutsSection,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-scan-heading-shortcuts"));
    out.line(&say(
        localizer,
        "cli-scan-shortcuts-summary",
        &[
            ("checked", format_count(section.checked)),
            ("broken", format_count(section.broken)),
        ],
    )?);

    if section.cancelled {
        out.line(&localizer.text("cli-scan-shortcuts-cancelled"));
    } // End of if cancelled.

    for finding in &section.findings {
        out.line(&format!("  {}", finding.path));

        if let Some(target) = &finding.target {
            let target_text: String = say(
                localizer,
                "cli-scan-shortcut-target",
                &[("target", target.clone())],
            )?;

            out.line(&format!("    {target_text}"));
        } // End of if let target.

        out.line(&format!("    {}", finding.message));
    } // End of for finding.

    Ok(())
} // End of fn write_shortcuts.

/// The unreadable paths.
fn write_issues(
    out: &mut TextOut,
    issues: &IssuesSection,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-scan-heading-unreadable"));

    let has_issues = issues.total > 0;

    if has_issues {
        out.line(&say(
            localizer,
            "cli-scan-unreadable-summary",
            &[("count", format_count(issues.total))],
        )?);

        for issue in &issues.paths {
            out.line(&format!("  {}", issue.message));
        } // End of for issue.

        let shown: u64 = u64::try_from(issues.paths.len()).unwrap_or(u64::MAX);
        let hidden: u64 = issues.total.saturating_sub(shown);
        let has_hidden = hidden > 0;

        if has_hidden {
            out.line(&say(
                localizer,
                "cli-scan-unreadable-more",
                &[("count", format_count(hidden))],
            )?);
        } // End of if has_hidden.
    } else {
        out.line(&localizer.text("cli-scan-unreadable-none"));
    } // End of if has_issues.

    Ok(())
} // End of fn write_issues.

/// The limitations, each as what, why and how to enable it.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn write_limitations(
    out: &mut TextOut,
    limitations: &[LimitationRow],
    localizer: &Localizer,
) -> Result<(), CliError> {
    let has_rows = !limitations.is_empty();

    if has_rows {
        out.heading(&localizer.text("cli-heading-limitations"));

        for limitation in limitations {
            out.line(&say(
                localizer,
                "cli-limitation-what",
                &[("text", limitation.what.clone())],
            )?);
            let why: String = say(
                localizer,
                "cli-limitation-why",
                &[("text", limitation.why.clone())],
            )?;

            out.line(&format!("  {why}"));

            if let Some(how) = &limitation.how_to_enable {
                let how_text: String =
                    say(localizer, "cli-limitation-how", &[("text", how.clone())])?;

                out.line(&format!("  {how_text}"));
            } // End of if let how.
        } // End of for limitation.
    } // End of if has_rows.

    Ok(())
} // End of fn write_limitations.
