//! The execution report: what a confirmed plan's run did to each item, the free space measured
//! before and after on every touched volume, the Limitations and the audit head.
//!
//! JSON follows `docs/schemas/execution-report.schema.json`; Markdown renders every sentence
//! through the front end's [`MessageFormatter`].

use std::path::Path;

use candor_os::{FreeSpace, Limitation, Message};
use serde::Serialize;

use super::{MessageFormatter, REPORT_SCHEMA_VERSION, ReportError};
use crate::cleaning::{ConfirmedPlan, ItemId, PlanAction, PlanId, PlanItem, SkipReason};
use crate::execute::VolumeMeasurement;
use crate::execute::{ActionOutcome, ActionResult, ElevationRecord, ExecutionSummary};

/// The `report_kind` of an execution report.
pub const EXECUTION_REPORT_KIND: &str = "execution";

/// The JSON form of an execution report.
#[derive(Debug, Serialize)]
struct ExecutionReport<'a> {
    /// [`REPORT_SCHEMA_VERSION`].
    schema_version: u32,
    /// Always [`EXECUTION_REPORT_KIND`].
    report_kind: &'static str,
    /// The plan id.
    plan_id: &'a PlanId,
    /// The confirmed plan hash, as 64 hex digits (equals the dry run's).
    plan_hash: String,
    /// One line per handled item.
    results: Vec<ResultLine<'a>>,
    /// Free space per touched volume.
    measurements: Vec<MeasurementLine<'a>>,
    /// Totals.
    totals: Totals,
    /// Elevated operations with the reason shown.
    elevations: &'a [ElevationRecord],
    /// What could not be done or measured.
    limitations: &'a [Limitation],
    /// The audit head after the run.
    audit_head: Option<AuditHeadLine>,
} // End of struct ExecutionReport.

/// One item's line.
#[derive(Debug, Serialize)]
struct ResultLine<'a> {
    /// The plan item id.
    item: ItemId,
    /// The path as planned (lossless).
    #[serde(serialize_with = "crate::cleaning::wide_path::serialize")]
    path: &'a Path,
    /// The rule id.
    rule_id: &'a str,
    /// `recycle`, `quarantine`, `permanent-delete`, `os-mechanism` or `report-only`.
    action: &'static str,
    /// Allocated bytes as planned.
    allocated_size: u64,
    /// Done, skipped (with the reason) or failed (with the message).
    #[serde(flatten)]
    outcome: &'a ActionOutcome,
    /// The audit record's sequence number.
    audit_seq: Option<u64>,
} // End of struct ResultLine.

/// One volume's measurement.
#[derive(Debug, Serialize)]
struct MeasurementLine<'a> {
    /// The volume root.
    #[serde(serialize_with = "crate::cleaning::wide_path::serialize")]
    volume_root: &'a Path,
    /// Free bytes before the first action.
    free_before: u64,
    /// Free bytes after the last action, when read.
    free_after: Option<u64>,
    /// After minus before (negative when free space shrank), when both were read.
    freed_bytes: Option<i128>,
} // End of struct MeasurementLine.

/// Counts and bytes.
#[derive(Debug, Default, Serialize)]
struct Totals {
    done: u64,
    skipped: u64,
    failed: u64,
    /// Sum of the measured per-volume changes (only volumes with both readings).
    freed_bytes: i128,
    /// Bytes moved into a same-volume quarantine: freed only when purged.
    held_until_purge_bytes: u64,
} // End of struct Totals.

/// The audit head in hex.
#[derive(Debug, Serialize)]
struct AuditHeadLine {
    seq: u64,
    hash: String,
} // End of struct AuditHeadLine.

/// Writes the run as pretty-printed JSON.
///
/// # Errors
///
/// [`ReportError::Encode`] when the report cannot be encoded.
pub fn to_json(plan: &ConfirmedPlan, summary: &ExecutionSummary) -> Result<String, ReportError> {
    let report: ExecutionReport<'_> = build(plan, summary);

    serde_json::to_string_pretty(&report).map_err(|error| ReportError::Encode(error.to_string()))
} // End of fn to_json.

/// Writes the run as Markdown, every sentence through `formatter`.
///
/// # Errors
///
/// [`ReportError::Text`] when a message cannot be rendered.
pub fn to_markdown(
    plan: &ConfirmedPlan,
    summary: &ExecutionSummary,
    formatter: &dyn MessageFormatter,
) -> Result<String, ReportError> {
    let report: ExecutionReport<'_> = build(plan, summary);
    let mut out = String::new();

    write_header(&mut out, &report, formatter)?;
    write_results(&mut out, &report, formatter)?;
    write_measurements(&mut out, &report, formatter)?;
    write_totals(&mut out, &report, formatter)?;
    write_elevations(&mut out, &report, formatter)?;
    write_limitations(&mut out, &report, formatter)?;
    write_audit_head(&mut out, &report, formatter)?;
    Ok(out)
} // End of fn to_markdown.

/// Collects the report view.
fn build<'a>(plan: &'a ConfirmedPlan, summary: &'a ExecutionSummary) -> ExecutionReport<'a> {
    let results: Vec<ResultLine<'a>> = summary
        .results
        .iter()
        .filter_map(|result| result_line(plan, result))
        .collect();
    let measurements: Vec<MeasurementLine<'a>> =
        summary.measurements.iter().map(measurement_line).collect();
    let totals: Totals = totals(summary);
    let audit_head: Option<AuditHeadLine> = summary.audit_head.map(|head| AuditHeadLine {
        seq: head.seq,
        hash: head.hash.to_string(),
    });

    ExecutionReport {
        schema_version: REPORT_SCHEMA_VERSION,
        report_kind: EXECUTION_REPORT_KIND,
        plan_id: &summary.plan_id,
        plan_hash: summary.plan_hash.to_string(),
        results,
        measurements,
        totals,
        elevations: &summary.elevations,
        limitations: &summary.limitations,
        audit_head,
    }
} // End of fn build.

/// The line of one result (`None` for an id the plan does not hold).
fn result_line<'a>(plan: &'a ConfirmedPlan, result: &'a ActionResult) -> Option<ResultLine<'a>> {
    let item: &PlanItem = plan.plan().item(result.item)?;

    Some(ResultLine {
        item: result.item,
        path: &item.path,
        rule_id: &item.rule.rule_id,
        action: action_name(&item.action),
        allocated_size: item.allocated_size,
        outcome: &result.outcome,
        audit_seq: result.audit_seq,
    })
} // End of fn result_line.

/// The kebab-case name of an action.
fn action_name(action: &PlanAction) -> &'static str {
    match action {
        PlanAction::Recycle => "recycle",
        PlanAction::Quarantine => "quarantine",
        PlanAction::PermanentDelete => "permanent-delete",
        PlanAction::OsMechanism { .. } => "os-mechanism",
        PlanAction::ReportOnly => "report-only",
    } // End of match action.
} // End of fn action_name.

/// The line of one measurement.
fn measurement_line(measurement: &VolumeMeasurement) -> MeasurementLine<'_> {
    let before: &FreeSpace = &measurement.before;

    MeasurementLine {
        volume_root: &before.volume_root,
        free_before: before.free_bytes,
        free_after: measurement.after.as_ref().map(|after| after.free_bytes),
        freed_bytes: measurement.freed_bytes(),
    }
} // End of fn measurement_line.

/// Counts outcomes and sums the measured change.
fn totals(summary: &ExecutionSummary) -> Totals {
    let mut totals = Totals {
        held_until_purge_bytes: summary.held_until_purge_bytes,
        ..Totals::default()
    };

    for result in &summary.results {
        match result.outcome {
            ActionOutcome::Done => totals.done = totals.done.saturating_add(1),
            ActionOutcome::Skipped { .. } => totals.skipped = totals.skipped.saturating_add(1),
            ActionOutcome::Failed { .. } => totals.failed = totals.failed.saturating_add(1),
        } // End of match outcome.
    } // End of for result.

    totals.freed_bytes = summary
        .measurements
        .iter()
        .filter_map(VolumeMeasurement::freed_bytes)
        .fold(0_i128, i128::saturating_add);
    totals
} // End of fn totals.

/// The title and the plan line.
fn write_header(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let title: String = formatter.format(&Message::new("execute-report-title"))?;
    let plan_line = Message::new("execute-report-plan")
        .with_arg("plan", report.plan_id.0.clone())
        .with_arg("hash", report.plan_hash.clone());

    push_line(out, &["# ", &title]);
    out.push('\n');
    push_line(out, &[&formatter.format(&plan_line)?]);
    out.push('\n');
    Ok(())
} // End of fn write_header.

/// The table of item results.
fn write_results(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    heading(out, "execute-report-results-heading", formatter)?;
    table_header(
        out,
        &[
            "execute-report-column-item",
            "execute-report-column-path",
            "execute-report-column-action",
            "execute-report-column-size",
            "execute-report-column-outcome",
        ],
        formatter,
    )?;

    for line in &report.results {
        let cells: Vec<String> = vec![
            line.item.0.to_string(),
            line.path.display().to_string(),
            formatter.format(&action_message(line.action))?,
            formatter.format(&bytes_message(line.allocated_size))?,
            formatter.format(&outcome_message(line.outcome))?,
        ];

        table_row(out, &cells);
    } // End of for line.

    out.push('\n');
    Ok(())
} // End of fn write_results.

/// The table of free-space measurements.
fn write_measurements(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    heading(out, "execute-report-measurements-heading", formatter)?;
    table_header(
        out,
        &[
            "execute-report-column-volume",
            "execute-report-column-before",
            "execute-report-column-after",
            "execute-report-column-freed",
        ],
        formatter,
    )?;

    for line in &report.measurements {
        let after: Message = line.free_after.map_or_else(
            || Message::new("execute-report-not-measured"),
            bytes_message,
        );
        let freed: Message = line.freed_bytes.map_or_else(
            || Message::new("execute-report-not-measured"),
            freed_message,
        );
        let cells: Vec<String> = vec![
            line.volume_root.display().to_string(),
            formatter.format(&bytes_message(line.free_before))?,
            formatter.format(&after)?,
            formatter.format(&freed)?,
        ];

        table_row(out, &cells);
    } // End of for line.

    out.push('\n');
    Ok(())
} // End of fn write_measurements.

/// The totals as bullets, with the "frees nothing until purge" line when it applies.
fn write_totals(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let totals: &Totals = &report.totals;
    let counts = Message::new("execute-report-totals")
        .with_arg("done", totals.done)
        .with_arg("skipped", totals.skipped)
        .with_arg("failed", totals.failed);
    let freed: Message = freed_message(totals.freed_bytes);
    let has_held_bytes = totals.held_until_purge_bytes > 0;

    heading(out, "execute-report-totals-heading", formatter)?;
    bullet(out, &counts, formatter)?;
    bullet(out, &freed, formatter)?;

    if has_held_bytes {
        let held = Message::new("execute-report-held-until-purge")
            .with_arg("bytes", totals.held_until_purge_bytes);

        bullet(out, &held, formatter)?;
    } // End of if has_held_bytes.

    out.push('\n');
    Ok(())
} // End of fn write_totals.

/// The elevated operations and their reasons.
fn write_elevations(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let has_elevations = !report.elevations.is_empty();

    if !has_elevations {
        return Ok(());
    } // End of if not has_elevations.

    heading(out, "execute-report-elevations-heading", formatter)?;

    for record in report.elevations {
        bullet(out, &record.reason, formatter)?;
    } // End of for record.

    out.push('\n');
    Ok(())
} // End of fn write_elevations.

/// The Limitations (what, then why).
fn write_limitations(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let has_limitations = !report.limitations.is_empty();

    if !has_limitations {
        return Ok(());
    } // End of if not has_limitations.

    heading(out, "execute-report-limitations-heading", formatter)?;

    for limitation in report.limitations {
        let what: String = formatter.format(limitation.what())?;
        let why: String = formatter.format(limitation.why())?;
        let how: String = match limitation.how_to_enable() {
            Some(message) => formatter.format(message)?,
            None => String::new(),
        }; // End of match how_to_enable.
        let has_how = !how.is_empty();

        if has_how {
            push_line(out, &["- ", &what, " ", &why, " ", &how]);
        } else {
            push_line(out, &["- ", &what, " ", &why]);
        } // End of if has_how.
    } // End of for limitation.

    out.push('\n');
    Ok(())
} // End of fn write_limitations.

/// The audit head line.
fn write_audit_head(
    out: &mut String,
    report: &ExecutionReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let message: Message = match &report.audit_head {
        Some(head) => Message::new("execute-report-audit-head")
            .with_arg("seq", head.seq)
            .with_arg("hash", head.hash.clone()),
        None => Message::new("execute-report-audit-empty"),
    }; // End of match audit_head.

    push_line(out, &[&formatter.format(&message)?]);
    Ok(())
} // End of fn write_audit_head.

/// The message naming an action.
fn action_message(action: &str) -> Message {
    Message::new("execute-report-action").with_arg("action", action.to_owned())
} // End of fn action_message.

/// A byte count.
fn bytes_message(bytes: u64) -> Message {
    Message::new("execute-report-bytes").with_arg("bytes", bytes)
} // End of fn bytes_message.

/// A measured change of free space (negative when it shrank).
fn freed_message(bytes: i128) -> Message {
    let clamped: i64 = i64::try_from(bytes).unwrap_or(if bytes < 0 { i64::MIN } else { i64::MAX });

    Message::new("execute-report-freed").with_arg("bytes", clamped)
} // End of fn freed_message.

/// The message of an outcome.
fn outcome_message(outcome: &ActionOutcome) -> Message {
    match outcome {
        ActionOutcome::Done => Message::new("execute-outcome-done"),
        ActionOutcome::Skipped { reason } => skip_message(*reason),
        ActionOutcome::Failed { error } => error.clone(),
    } // End of match outcome.
} // End of fn outcome_message.

/// The message of a skip reason.
#[must_use]
pub fn skip_message(reason: SkipReason) -> Message {
    let id: &'static str = match reason {
        SkipReason::Excluded => "execute-skip-excluded",
        SkipReason::Protected => "execute-skip-protected",
        SkipReason::InUse => "execute-skip-in-use",
        SkipReason::CloudPlaceholder => "execute-skip-cloud-placeholder",
        SkipReason::ReparsePoint => "execute-skip-reparse-point",
        SkipReason::ExtraHardLinks => "execute-skip-extra-hard-links",
        SkipReason::ProcessRunning => "execute-skip-process-running",
        SkipReason::Unreadable => "execute-skip-unreadable",
        SkipReason::ChangedSincePlan => "execute-skip-changed-since-plan",
        SkipReason::NoRecycleBin => "execute-skip-no-recycle-bin",
    }; // End of match reason.

    Message::new(id)
} // End of fn skip_message.

/// A `##` heading.
fn heading(
    out: &mut String,
    id: &'static str,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let text: String = formatter.format(&Message::new(id))?;

    push_line(out, &["## ", &text]);
    out.push('\n');
    Ok(())
} // End of fn heading.

/// A `-` bullet.
fn bullet(
    out: &mut String,
    message: &Message,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let text: String = formatter.format(message)?;

    push_line(out, &["- ", &text]);
    Ok(())
} // End of fn bullet.

/// A table header with its separator row.
fn table_header(
    out: &mut String,
    columns: &[&'static str],
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let mut titles: Vec<String> = Vec::with_capacity(columns.len());

    for column in columns {
        titles.push(formatter.format(&Message::new(*column))?);
    } // End of for column.

    table_row(out, &titles);
    table_row(out, &vec!["---".to_owned(); columns.len()]);
    Ok(())
} // End of fn table_header.

/// One table row, escaping cell text.
fn table_row(out: &mut String, cells: &[String]) {
    out.push('|');

    for cell in cells {
        out.push(' ');
        out.push_str(&escape_cell(cell));
        out.push_str(" |");
    } // End of for cell.

    out.push('\n');
} // End of fn table_row.

/// Appends `parts` and a line break.
fn push_line(out: &mut String, parts: &[&str]) {
    for part in parts {
        out.push_str(part);
    } // End of for part.

    out.push('\n');
} // End of fn push_line.

/// Escapes a table cell: `|` would end the cell and a line break would end the row.
fn escape_cell(text: &str) -> String {
    text.replace('|', r"\|").replace(['\r', '\n'], " ")
} // End of fn escape_cell.
