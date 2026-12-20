//! The recovery report (JSON and Markdown), its audit entries ([`AuditAction::RecoverFile`],
//! one per item) and its history record ([`HistoryKind::FileRecovery`]).
//!
//! The JSON report carries `schema_version`; the Markdown report renders every sentence
//! through the front end's [`MessageFormatter`], so the core holds no display text.

use std::fmt::Write as _;
use std::path::PathBuf;

use candor_os::{FileTime, Limitation, Message, WideText};
use serde::Serialize;

use crate::audit::{AuditAction, AuditError, AuditEvent, AuditOutcome, AuditReceipt, AuditSink};
use crate::cleaning::ItemId;
use crate::execute::VolumeMeasurement;
use crate::history::{HistoryKind, HistoryRecord};
use crate::recovery::model::{CandidateId, Condition, Verification};
use crate::recovery::plan::{ConfirmedRecoveryPlan, RecoveryPlanId, RecoveryPlanItem};
use crate::recovery::restore::{ItemOutcome, RestoreSummary, SkipReason};
use crate::report::{MessageFormatter, REPORT_SCHEMA_VERSION, ReportError};

/// The `report_kind` of a recovery report.
pub const RECOVERY_REPORT_KIND: &str = "file-recovery";

/// One finished recovery run, as the report, the audit and the history see it.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryRun<'a> {
    /// The confirmed plan.
    pub plan: &'a ConfirmedRecoveryPlan,
    /// What the restore did.
    pub summary: &'a RestoreSummary,
    /// The limits panel shown before the scan and anything that could not be done.
    pub limitations: &'a [Limitation],
    /// The audit head after the run's entries.
    pub audit_head: Option<AuditReceipt>,
} // End of struct RecoveryRun.

/// The JSON view.
#[derive(Debug, Serialize)]
struct RecoveryReport<'a> {
    /// Always [`REPORT_SCHEMA_VERSION`].
    schema_version: u32,
    /// Always [`RECOVERY_REPORT_KIND`].
    report_kind: &'static str,
    /// The plan id.
    plan_id: &'a RecoveryPlanId,
    /// The confirmed hash, hex.
    plan_hash: String,
    /// The source as shown to the user.
    source_label: &'a WideText,
    /// The destination folder.
    #[serde(with = "crate::cleaning::wide_path")]
    destination_folder: &'a PathBuf,
    /// One line per selected item.
    items: Vec<ReportLine<'a>>,
    /// Totals.
    totals: Totals,
    /// Limitations.
    limitations: &'a [Limitation],
    /// The audit head, when written.
    audit_head: Option<AuditHeadLine>,
} // End of struct RecoveryReport.

/// One item line: what was confirmed and how it ended.
#[derive(Debug, Serialize)]
struct ReportLine<'a> {
    /// The candidate.
    candidate: CandidateId,
    /// The path shown to the user.
    display_path: &'a WideText,
    /// The size.
    size: u64,
    /// The condition.
    condition: Condition,
    /// The verification.
    verification: Verification,
    /// The planned destination.
    #[serde(with = "crate::cleaning::wide_path")]
    destination: &'a PathBuf,
    /// How it ended.
    outcome: &'a ItemOutcome,
} // End of struct ReportLine.

/// Outcome counts and measured bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Totals {
    /// Files written completely.
    pub written: u64,
    /// Items skipped.
    pub skipped: u64,
    /// Items failed.
    pub failed: u64,
    /// Bytes written (measured).
    pub bytes_written: u64,
} // End of struct Totals.

/// The audit head line.
#[derive(Debug, Serialize)]
struct AuditHeadLine {
    /// Sequence number.
    seq: u64,
    /// Hash, hex.
    hash: String,
} // End of struct AuditHeadLine.

/// Writes the run as JSON.
///
/// # Errors
///
/// [`ReportError::Encode`] when the report cannot be encoded.
pub fn to_json(run: &RecoveryRun<'_>) -> Result<String, ReportError> {
    let report: RecoveryReport<'_> = build(run);

    serde_json::to_string_pretty(&report).map_err(|error| ReportError::Encode(error.to_string()))
} // End of fn to_json.

/// Writes the run as Markdown, every sentence through `formatter`.
///
/// # Errors
///
/// [`ReportError::Text`] when a message cannot be rendered.
pub fn to_markdown(
    run: &RecoveryRun<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<String, ReportError> {
    let report: RecoveryReport<'_> = build(run);
    let mut out = String::new();

    write_header(&mut out, &report, formatter)?;
    write_items(&mut out, &report, formatter)?;
    write_totals(&mut out, &report, formatter)?;
    write_limitations(&mut out, report.limitations, formatter)?;
    write_audit_head(&mut out, report.audit_head.as_ref(), formatter)?;
    Ok(out)
} // End of fn to_markdown.

/// Counts the outcomes of a summary.
#[must_use]
pub fn totals(summary: &RestoreSummary) -> Totals {
    let mut totals = Totals {
        bytes_written: summary.bytes_written,
        ..Totals::default()
    };

    for result in &summary.results {
        match result.outcome {
            ItemOutcome::Written { .. } => totals.written = totals.written.saturating_add(1),
            ItemOutcome::Skipped { .. } => totals.skipped = totals.skipped.saturating_add(1),
            ItemOutcome::Failed { .. } => totals.failed = totals.failed.saturating_add(1),
        } // End of match outcome.
    } // End of for result.

    totals
} // End of fn totals.

/// Collects the report view.
fn build<'a>(run: &RecoveryRun<'a>) -> RecoveryReport<'a> {
    let plan: &'a ConfirmedRecoveryPlan = run.plan;
    let items: Vec<ReportLine<'a>> = run
        .summary
        .results
        .iter()
        .filter_map(|result| {
            let item: &'a RecoveryPlanItem = plan.plan().item(result.candidate)?;

            Some(report_line(item, &result.outcome))
        })
        .collect();
    let audit_head: Option<AuditHeadLine> = run.audit_head.map(|head| AuditHeadLine {
        seq: head.seq,
        hash: head.hash.to_string(),
    });

    RecoveryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        report_kind: RECOVERY_REPORT_KIND,
        plan_id: &plan.plan().id,
        plan_hash: run.summary.plan_hash.to_string(),
        source_label: &plan.plan().source_label,
        destination_folder: &plan.plan().destination_folder,
        items,
        totals: totals(run.summary),
        limitations: run.limitations,
        audit_head,
    }
} // End of fn build.

/// The line of one item.
fn report_line<'a>(item: &'a RecoveryPlanItem, outcome: &'a ItemOutcome) -> ReportLine<'a> {
    ReportLine {
        candidate: item.candidate,
        display_path: &item.display_path,
        size: item.size,
        condition: item.condition,
        verification: item.verification,
        destination: &item.destination,
        outcome,
    }
} // End of fn report_line.

/// Title, plan, source and destination lines.
fn write_header(
    out: &mut String,
    report: &RecoveryReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let title: String = formatter.format(&Message::new("recovery-report-title"))?;
    let plan_line = Message::new("recovery-report-plan")
        .with_arg("plan", report.plan_id.0.clone())
        .with_arg("hash", report.plan_hash.clone());
    let source_line = Message::new("recovery-report-source")
        .with_arg("source", report.source_label.to_string_lossy());
    let destination_line = Message::new("recovery-report-destination")
        .with_arg("folder", report.destination_folder.display().to_string());

    push_line(out, &["# ", &title, "\n"]);

    for line in [plan_line, source_line, destination_line] {
        let text: String = formatter.format(&line)?;

        push_line(out, &[&text, "\n"]);
    } // End of for line.

    out.push('\n');
    Ok(())
} // End of fn write_header.

/// The confirmed list with each outcome.
fn write_items(
    out: &mut String,
    report: &RecoveryReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let heading: String = formatter.format(&Message::new("recovery-report-items-heading"))?;
    let columns: String = formatter.format(&Message::new("recovery-report-columns"))?;

    push_line(out, &["## ", &heading, "\n\n", &columns, "\n"]);
    push_line(out, &["|---|---|---|---|---|---|---|\n"]);

    for line in &report.items {
        write_item_line(out, line, formatter)?;
    } // End of for line.

    out.push('\n');
    Ok(())
} // End of fn write_items.

/// One table row.
fn write_item_line(
    out: &mut String,
    line: &ReportLine<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let condition: String = formatter.format(&condition_message(line.condition))?;
    let verification: String =
        formatter.format(&verification_message(line.verification, line.condition))?;
    let outcome: String = formatter.format(&outcome_message(line.outcome))?;
    let path: String = escape_cell(&line.display_path.to_string_lossy());
    let destination: String = escape_cell(&line.destination.display().to_string());
    let row: String = format!(
        "| {} | {path} | {} | {} | {} | {destination} | {} |\n",
        line.candidate.0,
        line.size,
        escape_cell(&condition),
        escape_cell(&verification),
        escape_cell(&outcome),
    );

    out.push_str(&row);
    Ok(())
} // End of fn write_item_line.

/// The condition sentence.
#[must_use]
pub fn condition_message(condition: Condition) -> Message {
    let (kind, reason): (&'static str, &'static str) = match condition {
        Condition::Intact => ("intact", "none"),
        Condition::PartiallyOverwritten { reason } => ("partial", partial_reason(reason)),
        Condition::Unrecoverable { reason } => ("unrecoverable", unrecoverable_reason(reason)),
    }; // End of match condition.

    Message::new("recovery-report-condition")
        .with_arg("condition", kind)
        .with_arg("reason", reason)
} // End of fn condition_message.

/// The selector of a partial reason.
fn partial_reason(reason: crate::recovery::model::PartialReason) -> &'static str {
    use crate::recovery::model::PartialReason;

    match reason {
        PartialReason::SomeExtentsReused => "some-reused",
        PartialReason::SomeExtentsZeroed => "some-zeroed",
        PartialReason::RunsEndEarly => "runs-end-early",
    } // End of match reason.
} // End of fn partial_reason.

/// The selector of an unrecoverable reason.
fn unrecoverable_reason(reason: crate::recovery::model::UnrecoverableReason) -> &'static str {
    use crate::recovery::model::UnrecoverableReason;

    match reason {
        UnrecoverableReason::AllExtentsReused => "all-reused",
        UnrecoverableReason::LikelyTrimmed => "likely-trimmed",
        UnrecoverableReason::NoRunlist => "no-runlist",
        UnrecoverableReason::Compressed => "compressed",
        UnrecoverableReason::Encrypted => "encrypted",
    } // End of match reason.
} // End of fn unrecoverable_reason.

/// The verification sentence. "Intact by allocation" is said only of Intact content; other
/// unchecked content reads as plainly not checked.
#[must_use]
pub fn verification_message(verification: Verification, condition: Condition) -> Message {
    let base = Message::new("recovery-report-verification");
    let is_intact = matches!(condition, Condition::Intact);
    let unchecked: &str = if is_intact {
        "not-checkable"
    } else {
        "not-checked"
    }; // End of if is_intact.

    match verification {
        Verification::StructureValid => base
            .with_arg("verification", "valid")
            .with_arg("offset", 0_u64),
        Verification::StructureInvalid { offset } => base
            .with_arg("verification", "invalid")
            .with_arg("offset", offset),
        Verification::NotCheckable => base
            .with_arg("verification", unchecked)
            .with_arg("offset", 0_u64),
    } // End of match verification.
} // End of fn verification_message.

/// The outcome sentence.
#[must_use]
pub fn outcome_message(outcome: &ItemOutcome) -> Message {
    let base = Message::new("recovery-report-outcome");

    match outcome {
        ItemOutcome::Written { path, sha256, .. } => base
            .with_arg("outcome", "written")
            .with_arg("path", path.display().to_string())
            .with_arg("sha256", sha256.clone()),
        ItemOutcome::Skipped { reason } => base
            .with_arg("outcome", skip_selector(*reason))
            .with_arg("path", "")
            .with_arg("sha256", ""),
        ItemOutcome::Failed { path, .. } => base
            .with_arg("outcome", "failed")
            .with_arg(
                "path",
                path.as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
            )
            .with_arg("sha256", ""),
    } // End of match outcome.
} // End of fn outcome_message.

/// The selector of a skip reason.
fn skip_selector(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::Unreadable => "skipped-unreadable",
        SkipReason::Cancelled => "skipped-cancelled",
    } // End of match reason.
} // End of fn skip_selector.

/// The totals line.
fn write_totals(
    out: &mut String,
    report: &RecoveryReport<'_>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let totals: Totals = report.totals;
    let line = Message::new("recovery-report-totals")
        .with_arg("written", totals.written)
        .with_arg("skipped", totals.skipped)
        .with_arg("failed", totals.failed)
        .with_arg("bytes", totals.bytes_written);
    let text: String = formatter.format(&line)?;

    push_line(out, &[&text, "\n\n"]);
    Ok(())
} // End of fn write_totals.

/// One bullet per limitation: what, then why.
fn write_limitations(
    out: &mut String,
    limitations: &[Limitation],
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let is_empty = limitations.is_empty();

    if is_empty {
        return Ok(());
    } // End of if is_empty.

    let heading: String = formatter.format(&Message::new("recovery-report-limitations-heading"))?;

    push_line(out, &["## ", &heading, "\n\n"]);

    for limitation in limitations {
        let what: String = formatter.format(limitation.what())?;
        let why: String = formatter.format(limitation.why())?;

        push_line(out, &["- ", &what, " ", &why, "\n"]);
    } // End of for limitation.

    out.push('\n');
    Ok(())
} // End of fn write_limitations.

/// The audit head line, when there is one.
fn write_audit_head(
    out: &mut String,
    head: Option<&AuditHeadLine>,
    formatter: &dyn MessageFormatter,
) -> Result<(), ReportError> {
    let Some(head) = head else {
        return Ok(());
    }; // End of let-else head.
    let line = Message::new("recovery-report-audit-head")
        .with_arg("seq", head.seq)
        .with_arg("hash", head.hash.clone());
    let text: String = formatter.format(&line)?;

    push_line(out, &[&text, "\n"]);
    Ok(())
} // End of fn write_audit_head.

/// Appends the parts.
fn push_line(out: &mut String, parts: &[&str]) {
    for part in parts {
        // Writing to a String cannot fail.
        let _infallible = out.write_str(part);
    } // End of for part.
} // End of fn push_line.

/// Escapes a Markdown table cell.
fn escape_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
} // End of fn escape_cell.

/// The audit events of a run: one [`AuditAction::RecoverFile`] per selected item.
#[must_use]
pub fn audit_events(plan: &ConfirmedRecoveryPlan, summary: &RestoreSummary) -> Vec<AuditEvent> {
    summary
        .results
        .iter()
        .filter_map(|result| {
            let item: &RecoveryPlanItem = plan.plan().item(result.candidate)?;

            Some(audit_event(plan, item, &result.outcome))
        })
        .collect()
} // End of fn audit_events.

/// The audit event of one item.
fn audit_event(
    plan: &ConfirmedRecoveryPlan,
    item: &RecoveryPlanItem,
    outcome: &ItemOutcome,
) -> AuditEvent {
    let (audit_outcome, path, bytes): (AuditOutcome, PathBuf, u64) = match outcome {
        ItemOutcome::Written { path, bytes, .. } => (AuditOutcome::Done, path.clone(), *bytes),
        ItemOutcome::Skipped { .. } => (AuditOutcome::Skipped, item.destination.clone(), 0),
        ItemOutcome::Failed {
            path,
            bytes_written,
            ..
        } => (
            AuditOutcome::Failed,
            path.clone().unwrap_or_else(|| item.destination.clone()),
            *bytes_written,
        ),
    }; // End of match outcome.

    AuditEvent {
        action: AuditAction::RecoverFile,
        outcome: audit_outcome,
        plan_hash: Some(plan.hash()),
        item: Some(ItemId(item.candidate.0)),
        rule: None,
        path,
        file_key: None,
        bytes,
        command: None,
        code: None,
    }
} // End of fn audit_event.

/// Appends the run's audit events; returns the new head (`None` when nothing was selected).
///
/// # Errors
///
/// [`AuditError`] from the sink; the caller reports it rather than continuing unrecorded.
pub fn append_audit(
    sink: &mut dyn AuditSink,
    plan: &ConfirmedRecoveryPlan,
    summary: &RestoreSummary,
    time: FileTime,
) -> Result<Option<AuditReceipt>, AuditError> {
    let mut head: Option<AuditReceipt> = None;

    for event in audit_events(plan, summary) {
        head = Some(sink.append(event, time)?);
    } // End of for event.

    Ok(head)
} // End of fn append_audit.

/// Appends the audit event of one item as soon as its outcome is known (used as the restore's
/// item recorder, so a crash never leaves a written file unaudited); returns the new head.
///
/// # Errors
///
/// [`AuditError`] from the sink; the restore stops after this item.
pub fn append_item_audit(
    sink: &mut dyn AuditSink,
    plan: &ConfirmedRecoveryPlan,
    item: &RecoveryPlanItem,
    outcome: &ItemOutcome,
    time: FileTime,
) -> Result<AuditReceipt, AuditError> {
    let event: AuditEvent = audit_event(plan, item, outcome);

    sink.append(event, time)
} // End of fn append_item_audit.

/// When the run happened and what it left behind, for the history record.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryInputs {
    /// When the restore started.
    pub started_at: FileTime,
    /// When it ended.
    pub finished_at: FileTime,
    /// Free space of the destination volume before and after.
    pub measurements: Vec<VolumeMeasurement>,
    /// The report files written.
    pub report_paths: Vec<PathBuf>,
} // End of struct HistoryInputs.

/// The [`HistoryKind::FileRecovery`] record of a run.
#[must_use]
pub fn history_record(run: &RecoveryRun<'_>, inputs: HistoryInputs) -> HistoryRecord {
    let written: u64 = totals(run.summary).written;

    HistoryRecord {
        id: 0,
        kind: HistoryKind::FileRecovery,
        started_at: inputs.started_at,
        finished_at: inputs.finished_at,
        plan_hash: Some(run.summary.plan_hash),
        rules: Vec::new(),
        items_done: written,
        measurements: inputs.measurements,
        report_paths: inputs.report_paths,
        audit_head: run.audit_head.map(|head| head.hash),
        limitations: run.limitations.to_vec(),
    }
} // End of fn history_record.
