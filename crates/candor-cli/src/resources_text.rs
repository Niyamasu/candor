//! The text rendering of a [`ResourcesReport`].

use crate::error::CliError;
use crate::i18n::Localizer;
use crate::resources_report::{ApplicationRow, MemorySection, ResourcesReport, SelfCostRow};
use crate::scan_text::{TextOut, say, write_limitations};
use crate::units::{format_bytes, format_count, format_percent};

/// Width of a size column.
const SIZE_WIDTH: usize = 12;
/// Width of the CPU column.
const CPU_WIDTH: usize = 8;
/// Width of the process-count column.
const COUNT_WIDTH: usize = 6;
/// Width of a reconciliation label.
const LABEL_WIDTH: usize = 40;

/// Renders one resources report as text.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_resources(
    report: &ResourcesReport,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let mut out = TextOut::default();

    write_title(&mut out, report, localizer)?;
    write_memory(&mut out, &report.memory, localizer)?;
    write_applications(&mut out, report, localizer)?;
    write_growth(&mut out, report, localizer)?;

    if let Some(row) = &report.self_cost {
        write_self_cost(&mut out, row, localizer)?;
    } // End of if let self_cost.

    write_limitations(&mut out, &report.limitations, localizer)?;

    Ok(out.into_text())
} // End of fn render_resources.

/// The title line, and the cancel note when Ctrl+C stopped the sampling.
fn write_title(
    out: &mut TextOut,
    report: &ResourcesReport,
    localizer: &Localizer,
) -> Result<(), CliError> {
    let planned: String = report
        .samples_planned
        .map_or_else(|| "-".to_owned(), |count| format_count(u64::from(count)));

    out.line(&say(
        localizer,
        "cli-resources-title",
        &[
            ("sample", format_count(u64::from(report.sample))),
            ("planned", planned),
            ("processes", format_count(report.processes.listed)),
            ("denied", format_count(report.processes.denied)),
        ],
    )?);

    if report.cancelled {
        out.line(&localizer.text("cli-resources-cancelled"));
    } // End of if cancelled.

    Ok(())
} // End of fn write_title.

/// Totals, the reconciliation lines and their notes.
fn write_memory(
    out: &mut TextOut,
    memory: &MemorySection,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-resources-heading-memory"));
    out.line(&say(
        localizer,
        "cli-resources-memory-totals",
        &[
            ("total", format_bytes(memory.physical_total)),
            ("available", format_bytes(memory.physical_available)),
            ("commit", format_bytes(memory.commit_total)),
            ("limit", format_bytes(memory.commit_limit)),
        ],
    )?);

    for line in &memory.lines {
        out.line(&format!(
            "  {:<LABEL_WIDTH$}{:>SIZE_WIDTH$}",
            line.label,
            format_bytes(line.bytes)
        ));
        out.line(&format!("      {}", line.explanation));
    } // End of for line.

    let has_lines = !memory.lines.is_empty();

    if has_lines {
        let check_id: &'static str = if memory.lines_sum_to_total {
            "cli-resources-lines-sum-exact"
        } else {
            "cli-resources-lines-sum-differs"
        };

        out.line(&localizer.text(check_id));
    } // End of if has_lines.

    if let Some(error) = &memory.error {
        out.line(&say(
            localizer,
            "cli-resources-reconcile-failed",
            &[("error", error.clone())],
        )?);
    } // End of if let error.

    for note in &memory.notes {
        out.line(&format!("  {note}"));
    } // End of for note.

    Ok(())
} // End of fn write_memory.

/// The applications table.
fn write_applications(
    out: &mut TextOut,
    report: &ResourcesReport,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-resources-heading-applications"));
    out.line(&format!(
        "  {:>SIZE_WIDTH$}{:>SIZE_WIDTH$}{:>CPU_WIDTH$}{:>COUNT_WIDTH$}  {}",
        localizer.text("cli-column-private"),
        localizer.text("cli-column-commit"),
        localizer.text("cli-column-cpu"),
        localizer.text("cli-column-processes"),
        localizer.text("cli-column-application"),
    ));

    for row in &report.applications {
        write_application(out, row);
    } // End of for row.

    Ok(())
} // End of fn write_applications.

/// One application: the numbers, then why its processes are grouped.
fn write_application(out: &mut TextOut, row: &ApplicationRow) {
    let cpu: String = row
        .cpu_percent
        .map_or_else(|| "-".to_owned(), format_percent);

    out.line(&format!(
        "  {:>SIZE_WIDTH$}{:>SIZE_WIDTH$}{cpu:>CPU_WIDTH$}{:>COUNT_WIDTH$}  {}",
        format_bytes(row.private_working_set),
        format_bytes(row.private_commit),
        format_count(row.processes),
        row.label,
    ));
    out.line(&format!("      {}", row.reason));

    if let Some(note) = &row.note {
        out.line(&format!("      {note}"));
    } // End of if let note.
} // End of fn write_application.

/// The "keeps growing" list, or why it is empty.
fn write_growth(
    out: &mut TextOut,
    report: &ResourcesReport,
    localizer: &Localizer,
) -> Result<(), CliError> {
    out.heading(&localizer.text("cli-resources-heading-growth"));

    if let Some(note) = &report.growth_note {
        out.line(&format!("  {note}"));
    } // End of if let growth_note.

    let has_growth = !report.growing.is_empty();
    let is_conclusive = report.growth_note.is_none();

    if has_growth {
        for row in &report.growing {
            out.line(&format!("  {} ({}): {}", row.image, row.pid, row.message));
        } // End of for row.
    } else if is_conclusive {
        out.line(&localizer.text("cli-resources-growth-none"));
    } // End of if has_growth.

    Ok(())
} // End of fn write_growth.

/// Candor's own cost.
fn write_self_cost(
    out: &mut TextOut,
    row: &SelfCostRow,
    localizer: &Localizer,
) -> Result<(), CliError> {
    let cpu: String = row
        .cpu_percent
        .map_or_else(|| "-".to_owned(), format_percent);

    out.heading(&localizer.text("cli-resources-heading-self-cost"));
    out.line(&say(
        localizer,
        "cli-resources-self-cost",
        &[
            ("pid", row.pid.to_string()),
            ("working", format_bytes(row.working_set)),
            ("peak", format_bytes(row.peak_working_set)),
            ("commit", format_bytes(row.private_commit)),
            ("seconds", format!("{:.2}", row.cpu_seconds)),
            ("cpu", cpu),
        ],
    )?);

    Ok(())
} // End of fn write_self_cost.
