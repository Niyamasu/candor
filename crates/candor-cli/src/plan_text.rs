//! The text renderings of Phase 2: the cleanup plan (dry run), the run preview and the run
//! summary. Every sentence comes from the Fluent files.

use candor_core::cleaning::{CleanupPlan, PlanAction, PlanHash, PlanItem, PlanSkip, risk_index};
use candor_core::execute::{ActionOutcome, ActionResult, ExecutionSummary};
use candor_core::report::execution_report::skip_message;
use candor_os::{Limitation, Message};
use candor_rules::RiskLevel;

use crate::error::CliError;
use crate::i18n::{LimitationText, Localizer};
use crate::scan_text::TextOut;
use crate::text::{line, render, render_value};
use crate::units::{format_bytes, format_signed_bytes};

/// The risk levels in report order.
const RISKS: [RiskLevel; 3] = [RiskLevel::Safe, RiskLevel::Review, RiskLevel::Advanced];

/// What the preview knows about one selected item at run time.
#[derive(Debug, Clone, PartialEq)]
pub struct PreviewLine<'a> {
    /// The item.
    pub item: &'a PlanItem,
    /// Why the run would skip it now (an exclusion added after planning), if it would.
    pub skip: Option<Message>,
} // End of struct PreviewLine.

/// Renders the dry-run plan with its plan code (`hash`) and the command that runs it.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_plan(
    plan: &CleanupPlan,
    hash: &PlanHash,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let mut out = TextOut::default();
    let item_count: String = plan.items.len().to_string();

    out.line(&localizer.text("plan-report-title"));
    out.line(&line(
        localizer,
        "plan-report-summary",
        &[
            ("plan", plan.id.0.clone()),
            ("items", item_count),
            ("hash", hash.to_string()),
        ],
    ));
    write_items(&mut out, &plan.items, localizer);
    write_cloud_warnings(&mut out, plan.items.iter(), localizer);
    write_skipped(&mut out, &plan.skipped, localizer);
    write_totals(&mut out, plan, localizer);
    write_limitations(&mut out, &plan.limitations, localizer)?;
    out.heading(&line(
        localizer,
        "cli-clean-plan-next",
        &[("plan", plan.id.0.clone()), ("hash", hash.to_string())],
    ));
    out.line(&localizer.text("cli-clean-plan-review-note"));
    out.line(&localizer.text("cli-clean-plan-permanent-note"));

    Ok(out.into_text())
} // End of fn render_plan.

/// Renders what `clean run --dry-run` would do: the selected items, the ones an exclusion now
/// skips, the cloud warnings and the bytes held until purge.
#[must_use]
pub fn render_preview(
    lines: &[PreviewLine<'_>],
    hash: &PlanHash,
    held_until_purge: u64,
    localizer: &Localizer,
) -> String {
    let mut out = TextOut::default();
    // Items that would be skipped now are listed with their reason but not counted as running.
    let count: String = lines
        .iter()
        .filter(|preview| preview.skip.is_none())
        .count()
        .to_string();

    out.line(&line(
        localizer,
        "cli-clean-preview-title",
        &[("items", count), ("hash", hash.to_string())],
    ));

    for preview in lines {
        out.line(&item_line(preview.item, true, localizer));

        if let Some(skip) = &preview.skip {
            let reason: String = render(localizer, skip);

            out.line(&line(
                localizer,
                "cli-clean-preview-skip",
                &[("reason", reason)],
            ));
        } // End of if let skip.
    } // End of for preview.

    write_cloud_warnings(
        &mut out,
        lines.iter().map(|preview| preview.item),
        localizer,
    );
    write_held_note(&mut out, held_until_purge, localizer);
    out.heading(&localizer.text("cli-clean-preview-nothing-changed"));

    out.into_text()
} // End of fn render_preview.

/// Renders a finished run: one line per item, the space measured per volume, the bytes held
/// in quarantine until purge, and where the history record and reports are.
///
/// # Errors
///
/// [`CliError::I18n`] when a limitation cannot be rendered.
pub fn render_run(
    summary: &ExecutionSummary,
    history_id: i64,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let mut out = TextOut::default();

    out.line(&line(
        localizer,
        "cli-clean-run-title",
        &[
            ("plan", summary.plan_id.0.clone()),
            ("hash", summary.plan_hash.to_string()),
        ],
    ));

    for result in &summary.results {
        out.line(&result_line(result, localizer));
    } // End of for result.

    out.heading(&localizer.text("cli-clean-run-space-heading"));

    for measurement in &summary.measurements {
        let volume: String = measurement.before.volume_root.display().to_string();
        let before: String = format_bytes(measurement.before.free_bytes);
        let after: String = measurement.after.as_ref().map_or_else(
            || localizer.text("cli-value-unknown"),
            |after| format_bytes(after.free_bytes),
        );
        let freed: String = measurement
            .freed_bytes()
            .map_or_else(|| localizer.text("cli-value-unknown"), format_signed_bytes);

        out.line(&line(
            localizer,
            "cli-clean-run-space",
            &[
                ("volume", volume),
                ("before", before),
                ("after", after),
                ("freed", freed),
            ],
        ));
    } // End of for measurement.

    write_held_note(&mut out, summary.held_until_purge_bytes, localizer);
    write_limitations(&mut out, &summary.limitations, localizer)?;
    out.heading(&line(
        localizer,
        "cli-clean-run-recorded",
        &[("history", history_id.to_string())],
    ));

    Ok(out.into_text())
} // End of fn render_run.

/// The items section.
fn write_items(out: &mut TextOut, items: &[PlanItem], localizer: &Localizer) {
    out.heading(&localizer.text("plan-report-items-heading"));

    let is_empty = items.is_empty();

    if is_empty {
        out.line(&localizer.text("plan-report-none"));
    } // End of if is_empty.

    for item in items {
        out.line(&item_line(item, item.preselected, localizer));

        let reason: String = render(localizer, &item.reason);

        out.line(&line(
            localizer,
            "cli-clean-item-detail",
            &[("reason", reason), ("rule", item.rule.rule_id.clone())],
        ));

        if let PlanAction::OsMechanism {
            command,
            needs_admin,
            ..
        } = &item.action
        {
            let program: String = command.program.relative_path().to_owned();

            out.line(&line(
                localizer,
                "cli-clean-item-command",
                &[("program", program)],
            ));

            if *needs_admin {
                out.line(&format!(
                    "    {}",
                    localizer.text("plan-report-needs-admin")
                ));
            } // End of if needs_admin.
        } // End of if let OsMechanism.
    } // End of for item.
} // End of fn write_items.

/// One item: selection mark, id, risk, action, size and path.
fn item_line(item: &PlanItem, selected: bool, localizer: &Localizer) -> String {
    let mark_id: &'static str = if selected {
        "cli-clean-mark-selected"
    } else {
        "cli-clean-mark-not-selected"
    }; // End of if selected.
    let risk: String = localizer.text(risk_id(item.risk));
    let action: String = localizer.text(action_id(&item.action));
    let size: String = format_bytes(item.allocated_size);

    line(
        localizer,
        "cli-clean-item",
        &[
            ("mark", localizer.text(mark_id)),
            ("item", item.id.0.to_string()),
            ("risk", risk),
            ("action", action),
            ("size", size),
            ("path", item.path.display().to_string()),
        ],
    )
} // End of fn item_line.

/// The cloud-synced warnings (rule 7), shown on every plan and preview.
fn write_cloud_warnings<'a>(
    out: &mut TextOut,
    items: impl Iterator<Item = &'a PlanItem>,
    localizer: &Localizer,
) {
    let warned: Vec<&PlanItem> = items.filter(|item| item.cloud_warning.is_some()).collect();
    let has_warnings = !warned.is_empty();

    if has_warnings {
        out.heading(&localizer.text("plan-report-warnings-heading"));
    } // End of if has_warnings.

    for item in warned {
        let provider: String = item
            .cloud_warning
            .as_ref()
            .map(|sync| sync.name.clone())
            .unwrap_or_default();
        let warning: String = line(localizer, "plan-cloud-warning", &[("provider", provider)]);

        out.line(&line(
            localizer,
            "cli-clean-warning",
            &[
                ("path", item.path.display().to_string()),
                ("warning", warning),
            ],
        ));
    } // End of for item.
} // End of fn write_cloud_warnings.

/// The items the plan left out, with the reason.
fn write_skipped(out: &mut TextOut, skipped: &[PlanSkip], localizer: &Localizer) {
    let has_skipped = !skipped.is_empty();

    if has_skipped {
        out.heading(&localizer.text("plan-report-skipped-heading"));
    } // End of if has_skipped.

    for skip in skipped {
        let reason: String = render_value(localizer, &skip.reason);

        out.line(&line(
            localizer,
            "cli-clean-skipped",
            &[
                ("path", skip.path.display().to_string()),
                ("reason", reason),
                ("rule", skip.rule_id.clone()),
            ],
        ));
    } // End of for skip.
} // End of fn write_skipped.

/// Totals per risk level and the same-disk quarantine note (rule 6).
fn write_totals(out: &mut TextOut, plan: &CleanupPlan, localizer: &Localizer) {
    out.heading(&localizer.text("plan-report-totals-heading"));

    for risk in RISKS {
        let index: usize = risk_index(risk);
        let items: u64 = plan.totals.items.get(index).copied().unwrap_or_default();
        let bytes: u64 = plan
            .totals
            .allocated_bytes
            .get(index)
            .copied()
            .unwrap_or_default();

        out.line(&line(
            localizer,
            "plan-report-total-line",
            &[
                ("risk", localizer.text(risk_id(risk))),
                ("items", items.to_string()),
                ("bytes", bytes.to_string()),
            ],
        ));
    } // End of for risk.

    write_held_note(
        out,
        plan.totals.quarantine_bytes_freed_only_after_purge,
        localizer,
    );
} // End of fn write_totals.

/// "N bytes go to quarantine on the same drive: 0 bytes are freed until you purge".
fn write_held_note(out: &mut TextOut, held_bytes: u64, localizer: &Localizer) {
    let is_holding = held_bytes > 0;

    if is_holding {
        out.line(&line(
            localizer,
            "plan-quarantine-same-volume-note",
            &[("bytes", held_bytes.to_string())],
        ));
    } // End of if is_holding.
} // End of fn write_held_note.

/// The limitations, as what / why / how.
fn write_limitations(
    out: &mut TextOut,
    limitations: &[Limitation],
    localizer: &Localizer,
) -> Result<(), CliError> {
    let has_rows = !limitations.is_empty();

    if has_rows {
        out.heading(&localizer.text("plan-report-limitations-heading"));
    } // End of if has_rows.

    for limitation in limitations {
        let text: LimitationText = localizer.format_limitation(limitation)?;

        out.line(&line(
            localizer,
            "cli-limitation-what",
            &[("text", text.what)],
        ));
        out.line(&format!(
            "  {}",
            line(localizer, "cli-limitation-why", &[("text", text.why)])
        ));

        if let Some(how) = text.how_to_enable {
            out.line(&format!(
                "  {}",
                line(localizer, "cli-limitation-how", &[("text", how)])
            ));
        } // End of if let how.
    } // End of for limitation.

    Ok(())
} // End of fn write_limitations.

/// One run result line.
fn result_line(result: &ActionResult, localizer: &Localizer) -> String {
    let item: String = result.item.0.to_string();

    match &result.outcome {
        ActionOutcome::Done => line(localizer, "cli-clean-result-done", &[("item", item)]),
        ActionOutcome::Skipped { reason } => {
            let why: String = render(localizer, &skip_message(*reason));

            line(
                localizer,
                "cli-clean-result-skipped",
                &[("item", item), ("reason", why)],
            )
        }
        ActionOutcome::Failed { error } => {
            let why: String = render(localizer, error);

            line(
                localizer,
                "cli-clean-result-failed",
                &[("item", item), ("reason", why)],
            )
        }
    } // End of match outcome.
} // End of fn result_line.

/// The message id naming a risk level.
#[must_use]
pub fn risk_id(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "plan-risk-safe",
        RiskLevel::Review => "plan-risk-review",
        RiskLevel::Advanced => "plan-risk-advanced",
    } // End of match risk.
} // End of fn risk_id.

/// The message id naming an action.
#[must_use]
pub fn action_id(action: &PlanAction) -> &'static str {
    match action {
        PlanAction::Recycle => "plan-action-recycle",
        PlanAction::Quarantine => "plan-action-quarantine",
        PlanAction::PermanentDelete => "plan-action-permanent-delete",
        PlanAction::OsMechanism { .. } => "plan-action-os-mechanism",
        PlanAction::ReportOnly => "plan-action-report-only",
    } // End of match action.
} // End of fn action_id.
