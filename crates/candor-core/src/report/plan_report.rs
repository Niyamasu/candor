//! The cleanup-plan report: JSON for programs (`docs/schemas/plan-report.schema.json`) and
//! Markdown for people.
//!
//! Both carry every line with its size, reason, risk, action and cloud warning, the skipped
//! candidates, the totals (with the same-volume quarantine note, rule 6) and the plan hash the
//! user confirms. Every sentence of the Markdown comes from the [`MessageFormatter`].

use candor_os::{FileTime, Limitation, Message, OsCommand};
use candor_rules::RiskLevel;
use serde::Serialize;

use super::{MessageFormatter, REPORT_SCHEMA_VERSION, ReportError};
use crate::cleaning::{
    CleanupPlan, PlanAction, PlanHash, PlanId, PlanItem, PlanSkip, PlanTotals, plan_hash,
    risk_index,
};

/// The `report_kind` of a plan report.
pub const PLAN_REPORT_KIND: &str = "cleanup-plan";

/// The risk levels in report order.
const RISKS: [RiskLevel; 3] = [RiskLevel::Safe, RiskLevel::Review, RiskLevel::Advanced];

/// The JSON form of a plan report.
#[derive(Debug, Serialize)]
struct PlanReport<'a> {
    /// [`REPORT_SCHEMA_VERSION`].
    schema_version: u32,
    /// Always [`PLAN_REPORT_KIND`].
    report_kind: &'static str,
    /// The plan's own schema version.
    plan_schema_version: u32,
    /// The SHA-256 the user confirms, as 64 hex digits.
    plan_hash: String,
    /// The plan id.
    plan_id: &'a PlanId,
    /// When the plan was built.
    created_at: FileTime,
    /// Every line.
    items: &'a [PlanItem],
    /// Every candidate that did not become a line.
    skipped: &'a [PlanSkip],
    /// Totals by risk.
    totals: &'a PlanTotals,
    /// What could not be checked.
    limitations: &'a [Limitation],
} // End of struct PlanReport.

/// Writes `plan` as pretty-printed JSON.
///
/// # Errors
///
/// [`ReportError::Encode`] when the plan cannot be hashed or encoded.
pub fn to_json(plan: &CleanupPlan) -> Result<String, ReportError> {
    let hash: PlanHash = hash_of(plan)?;
    let report = PlanReport {
        schema_version: REPORT_SCHEMA_VERSION,
        report_kind: PLAN_REPORT_KIND,
        plan_schema_version: plan.schema_version,
        plan_hash: hash.to_string(),
        plan_id: &plan.id,
        created_at: plan.created_at,
        items: &plan.items,
        skipped: &plan.skipped,
        totals: &plan.totals,
        limitations: &plan.limitations,
    };

    serde_json::to_string_pretty(&report).map_err(|error| ReportError::Encode(error.to_string()))
} // End of fn to_json.

/// Writes `plan` as Markdown, every sentence through `formatter`.
///
/// # Errors
///
/// [`ReportError::Text`] when a message cannot be rendered, [`ReportError::Encode`] when the
/// plan cannot be hashed.
pub fn to_markdown(
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<String, ReportError> {
    let hash: PlanHash = hash_of(plan)?;
    let mut out = String::new();

    write_header(&mut out, plan, &hash, formatter)?;
    write_items(&mut out, plan, formatter)?;
    write_commands(&mut out, plan, formatter)?;
    write_warnings(&mut out, plan, formatter)?;
    write_skipped(&mut out, plan, formatter)?;
    write_totals(&mut out, plan, formatter)?;
    write_limitations(&mut out, plan, formatter)?;
    Ok(out)
} // End of fn to_markdown.

/// The plan hash, as a report error on failure.
fn hash_of(plan: &CleanupPlan) -> Result<PlanHash, ReportError> {
    plan_hash(plan).map_err(|error| ReportError::Encode(error.to_string()))
} // End of fn hash_of.

/// The title and the summary line.
fn write_header(
    out: &mut String,
    plan: &CleanupPlan,
    hash: &PlanHash,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let item_count: u64 = u64::try_from(plan.items.len()).unwrap_or(u64::MAX);
    let summary: Message = Message::new("plan-report-summary")
        .with_arg("plan", plan.id.0.clone())
        .with_arg("hash", hash.to_string())
        .with_arg("items", item_count);

    heading(out, 1, &Message::new("plan-report-title"), formatter)?;
    paragraph(out, &summary, formatter)
} // End of fn write_header.

/// The table of every line.
fn write_items(
    out: &mut String,
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let columns: [&'static str; 7] = [
        "plan-report-column-item",
        "plan-report-column-risk",
        "plan-report-column-action",
        "plan-report-column-size",
        "plan-report-column-selected",
        "plan-report-column-path",
        "plan-report-column-reason",
    ];

    heading(
        out,
        2,
        &Message::new("plan-report-items-heading"),
        formatter,
    )?;

    if plan.items.is_empty() {
        return paragraph(out, &Message::new("plan-report-none"), formatter);
    } // End of if no items.

    table_header(out, &columns, formatter)?;

    for item in &plan.items {
        let cells: [String; 7] = [
            item.id.0.to_string(),
            formatter.format(&risk_message(item.risk))?,
            formatter.format(&action_message(&item.action))?,
            item.allocated_size.to_string(),
            formatter.format(&selected_message(item.preselected))?,
            code(&item.path.display().to_string()),
            formatter.format(&item.reason)?,
        ];

        table_row(out, &cells);
    } // End of for item.

    out.push('\n');
    Ok(())
} // End of fn write_items.

/// The exact command lines of OS-mechanism lines (real run and dry run).
fn write_commands(
    out: &mut String,
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let mechanisms: Vec<(&PlanItem, &OsCommand, Option<&OsCommand>, bool)> = plan
        .items
        .iter()
        .filter_map(|item| match &item.action {
            PlanAction::OsMechanism {
                command,
                dry_run,
                needs_admin,
            } => Some((item, command, dry_run.as_ref(), *needs_admin)),
            _ => None,
        })
        .collect();

    if mechanisms.is_empty() {
        return Ok(());
    } // End of if no mechanisms.

    heading(
        out,
        2,
        &Message::new("plan-report-commands-heading"),
        formatter,
    )?;

    for (item, command, dry_run, needs_admin) in mechanisms {
        let run: Message = Message::new("plan-report-command")
            .with_arg("item", item.id.0)
            .with_arg("command", command_text(command));

        bullet(out, &run, formatter)?;

        if let Some(dry) = dry_run {
            let dry_message: Message =
                Message::new("plan-report-dry-run-command").with_arg("command", command_text(dry));

            bullet(out, &dry_message, formatter)?;
        } // End of if let dry.

        if needs_admin {
            bullet(out, &Message::new("plan-report-needs-admin"), formatter)?;
        } // End of if needs_admin.
    } // End of for mechanisms.

    out.push('\n');
    Ok(())
} // End of fn write_commands.

/// The cloud-sync warning of every synced line (rule 7).
fn write_warnings(
    out: &mut String,
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let warned: Vec<&PlanItem> = plan
        .items
        .iter()
        .filter(|item| item.cloud_warning.is_some())
        .collect();

    if warned.is_empty() {
        return Ok(());
    } // End of if none warned.

    heading(
        out,
        2,
        &Message::new("plan-report-warnings-heading"),
        formatter,
    )?;

    for item in warned {
        let provider: String = item
            .cloud_warning
            .as_ref()
            .map(|sync| sync.name.clone())
            .unwrap_or_default();
        let warning: Message = Message::new("plan-cloud-warning").with_arg("provider", provider);
        let text: String = formatter.format(&warning)?;

        push_line(
            out,
            &["- ", &code(&item.path.display().to_string()), ": ", &text],
        );
    } // End of for item.

    out.push('\n');
    Ok(())
} // End of fn write_warnings.

/// The skipped candidates.
fn write_skipped(
    out: &mut String,
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let columns: [&'static str; 3] = [
        "plan-report-column-path",
        "plan-report-column-rule",
        "plan-report-column-reason",
    ];

    heading(
        out,
        2,
        &Message::new("plan-report-skipped-heading"),
        formatter,
    )?;

    if plan.skipped.is_empty() {
        return paragraph(out, &Message::new("plan-report-none"), formatter);
    } // End of if none skipped.

    table_header(out, &columns, formatter)?;

    for skip in &plan.skipped {
        let cells: [String; 3] = [
            code(&skip.path.display().to_string()),
            code(&skip.rule_id),
            formatter.format(&candor_os::ToMessage::to_message(&skip.reason))?,
        ];

        table_row(out, &cells);
    } // End of for skip.

    out.push('\n');
    Ok(())
} // End of fn write_skipped.

/// The totals per risk and the same-volume quarantine note.
fn write_totals(
    out: &mut String,
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    heading(
        out,
        2,
        &Message::new("plan-report-totals-heading"),
        formatter,
    )?;

    for risk in RISKS {
        let index: usize = risk_index(risk);
        let items: u64 = plan.totals.items.get(index).copied().unwrap_or(0);
        let bytes: u64 = plan.totals.allocated_bytes.get(index).copied().unwrap_or(0);
        let risk_text: String = formatter.format(&risk_message(risk))?;
        let line: Message = Message::new("plan-report-total-line")
            .with_arg("risk", risk_text)
            .with_arg("items", items)
            .with_arg("bytes", bytes);

        bullet(out, &line, formatter)?;
    } // End of for risk.

    let note: Message = Message::new("plan-quarantine-same-volume-note")
        .with_arg("bytes", plan.totals.quarantine_bytes_freed_only_after_purge);

    bullet(out, &note, formatter)?;
    out.push('\n');
    Ok(())
} // End of fn write_totals.

/// What could not be checked.
fn write_limitations(
    out: &mut String,
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    if plan.limitations.is_empty() {
        return Ok(());
    } // End of if no limitations.

    heading(
        out,
        2,
        &Message::new("plan-report-limitations-heading"),
        formatter,
    )?;

    for limitation in &plan.limitations {
        let what: String = formatter.format(limitation.what())?;
        let why: String = formatter.format(limitation.why())?;

        push_line(out, &["- ", &what, " ", &why]);
    } // End of for limitation.

    out.push('\n');
    Ok(())
} // End of fn write_limitations.

/// The message naming a risk level.
fn risk_message(risk: RiskLevel) -> Message {
    let id: &'static str = match risk {
        RiskLevel::Safe => "plan-risk-safe",
        RiskLevel::Review => "plan-risk-review",
        RiskLevel::Advanced => "plan-risk-advanced",
    }; // End of match risk.

    Message::new(id)
} // End of fn risk_message.

/// The message naming an action.
fn action_message(action: &PlanAction) -> Message {
    let id: &'static str = match action {
        PlanAction::Recycle => "plan-action-recycle",
        PlanAction::Quarantine => "plan-action-quarantine",
        PlanAction::PermanentDelete => "plan-action-permanent-delete",
        PlanAction::OsMechanism { .. } => "plan-action-os-mechanism",
        PlanAction::ReportOnly => "plan-action-report-only",
    }; // End of match action.

    Message::new(id)
} // End of fn action_message.

/// The message for the pre-selected column.
fn selected_message(preselected: bool) -> Message {
    let id: &'static str = if preselected {
        "plan-report-selected-yes"
    } else {
        "plan-report-selected-no"
    }; // End of if preselected.

    Message::new(id)
} // End of fn selected_message.

/// The command line as shown: the program under `%SystemRoot%`, then each argument (display
/// text only; the command itself is never rebuilt from it).
fn command_text(command: &OsCommand) -> String {
    let mut text: String = format!(r"%SystemRoot%\{}", command.program.relative_path());

    for arg in &command.args {
        text.push(' ');
        text.push_str(&arg.to_string_lossy());
    } // End of for arg.

    text
} // End of fn command_text.

/// Writes a heading of `level`.
fn heading(
    out: &mut String,
    level: usize,
    message: &Message,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let text: String = formatter.format(message)?;

    push_line(out, &[&"#".repeat(level), " ", &text, "\n"]);
    Ok(())
} // End of fn heading.

/// Writes a paragraph.
fn paragraph(
    out: &mut String,
    message: &Message,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let text: String = formatter.format(message)?;

    push_line(out, &[&text, "\n"]);
    Ok(())
} // End of fn paragraph.

/// Writes one bullet.
fn bullet(
    out: &mut String,
    message: &Message,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let text: String = formatter.format(message)?;

    push_line(out, &["- ", &text]);
    Ok(())
} // End of fn bullet.

/// Writes a table header with its separator row.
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

/// Writes one table row, escaping cell text.
fn table_row(out: &mut String, cells: &[String]) {
    out.push('|');

    for cell in cells {
        push_line_part(out, &[" ", &escape_cell(cell), " |"]);
    } // End of for cell.

    out.push('\n');
} // End of fn table_row.

/// Appends `parts` and a line break.
fn push_line(out: &mut String, parts: &[&str]) {
    push_line_part(out, parts);
    out.push('\n');
} // End of fn push_line.

/// Appends `parts` with no line break.
fn push_line_part(out: &mut String, parts: &[&str]) {
    for part in parts {
        out.push_str(part);
    } // End of for part.
} // End of fn push_line_part.

/// Escapes a table cell: `|` would end the cell and a line break would end the row.
fn escape_cell(text: &str) -> String {
    text.replace('|', r"\|").replace(['\r', '\n'], " ")
} // End of fn escape_cell.

/// Formats text as inline code, with a fence longer than any backtick run inside.
fn code(text: &str) -> String {
    let longest_run: usize = text
        .split(|c: char| c != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence: String = "`".repeat(longest_run.saturating_add(1));

    format!("{fence}{text}{fence}")
} // End of fn code.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_fence_outgrows_backticks_and_cells_escape_pipes() {
        assert_eq!(code("a"), "`a`");
        assert_eq!(code("a`b"), "``a`b``");
        assert_eq!(escape_cell("a|b\nc"), r"a\|b c");
    } // End of fn code_fence_outgrows_backticks_and_cells_escape_pipes.
} // End of mod tests.
