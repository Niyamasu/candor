//! The text of `candor recover`: the limits panel, scan results, the restore preview and
//! summary, and the imaging result. Every line comes from `cli.ftl` or `recovery.ftl`.

use std::path::Path;

use candor_core::cleaning::PlanHash;
use candor_core::recovery::plan::{ConfirmedRecoveryPlan, RecoveryPlan, RecoveryPlanItem};
use candor_core::recovery::report::{condition_message, outcome_message, verification_message};
use candor_core::recovery::restore::RestoreSummary;
use candor_core::recovery::{RecoveryCandidate, RecoverySource};
use candor_os::Limitation;

use crate::error::CliError;
use crate::i18n::{LimitationText, Localizer};
use crate::recover::ImageCopy;
use crate::text::{line, render};
use crate::units::format_bytes;

/// The limits panel: a title, then each limit's what, why and (when any) how.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_limits(panel: &[Limitation], localizer: &Localizer) -> Result<String, CliError> {
    let mut lines: Vec<String> = vec![localizer.text("cli-recover-limits-title")];

    for limitation in panel {
        lines.extend(limitation_lines(limitation, localizer)?);
    } // End of for limitation.

    Ok(lines.join("\n"))
} // End of fn render_limits.

/// One limitation as two or three indented lines.
fn limitation_lines(
    limitation: &Limitation,
    localizer: &Localizer,
) -> Result<Vec<String>, CliError> {
    let text: LimitationText = localizer.format_limitation(limitation)?;
    let mut lines: Vec<String> = vec![
        line(localizer, "cli-recover-limit-what", &[("what", text.what)]),
        line(localizer, "cli-recover-limit-why", &[("why", text.why)]),
    ];

    if let Some(how) = text.how_to_enable {
        lines.push(line(localizer, "cli-recover-limit-how", &[("how", how)]));
    } // End of if let how.

    Ok(lines)
} // End of fn limitation_lines.

/// The candidates found, what could not be checked, and the saved plan's id and code.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_scan(
    candidates: &[RecoveryCandidate],
    limitations: &[Limitation],
    saved: Option<&(RecoveryPlan, PlanHash)>,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let count: String = candidates.len().to_string();
    let mut lines: Vec<String> = vec![line(localizer, "cli-recover-found", &[("count", count)])];
    let plan: Option<&RecoveryPlan> = saved.map(|(plan, _)| plan);

    for candidate in candidates {
        lines.push(candidate_line(candidate, localizer));
        lines.extend(plan.map(|plan| plan_line(plan, candidate, localizer)));
    } // End of for candidate.

    let has_limitations = !limitations.is_empty();

    if has_limitations {
        lines.push(localizer.text("cli-recover-not-checked"));

        for limitation in limitations {
            lines.extend(limitation_lines(limitation, localizer)?);
        } // End of for limitation.
    } // End of if has_limitations.

    match saved {
        Some((saved_plan, hash)) => lines.push(line(
            localizer,
            "cli-recover-plan-saved",
            &[
                ("plan", saved_plan.id.0.clone()),
                ("code", hash.to_string()),
            ],
        )),
        None => lines.push(localizer.text("cli-recover-no-plan")),
    } // End of match saved.

    Ok(lines.join("\n"))
} // End of fn render_scan.

/// `#id  condition  verification  size  path`.
fn candidate_line(candidate: &RecoveryCandidate, localizer: &Localizer) -> String {
    let condition: String = render(localizer, &condition_message(candidate.condition));
    let verification: String = render(
        localizer,
        &verification_message(candidate.verification, candidate.condition),
    );
    let shown: String = shown_name(candidate);
    let source: &'static str = source_id(&candidate.source);

    line(
        localizer,
        "cli-recover-candidate",
        &[
            ("id", candidate.id.0.to_string()),
            ("condition", condition),
            ("verification", verification),
            ("size", format_bytes(candidate.size)),
            ("source", localizer.text(source)),
            ("path", shown),
        ],
    )
} // End of fn candidate_line.

/// Where a listed candidate goes in the saved plan: its destination and whether it is restored
/// without `--item`, or that it is not in the plan (no readable data).
fn plan_line(plan: &RecoveryPlan, candidate: &RecoveryCandidate, localizer: &Localizer) -> String {
    let id: String = candidate.id.0.to_string();

    match plan.item(candidate.id) {
        Some(item) => {
            let destination: String = item.destination.to_string_lossy().into_owned();
            let message_id: &str = planned_message_id(item);

            line(
                localizer,
                message_id,
                &[("id", id), ("destination", destination)],
            )
        }
        None => line(
            localizer,
            "cli-recover-candidate-not-in-plan",
            &[("id", id)],
        ),
    } // End of match plan.item.
} // End of fn plan_line.

/// The message of a planned item: selected by default, or only when named with `--item`.
fn planned_message_id(item: &RecoveryPlanItem) -> &'static str {
    if item.is_preselected() {
        "cli-recover-candidate-planned"
    } else {
        "cli-recover-candidate-review"
    } // End of if is_preselected.
} // End of fn planned_message_id.

/// The recovered path, else the name, else nothing (the line shows the id).
fn shown_name(candidate: &RecoveryCandidate) -> String {
    candidate
        .path
        .as_ref()
        .or(candidate.name.as_ref())
        .map(|text| text.to_string_lossy())
        .unwrap_or_default()
} // End of fn shown_name.

/// The message id naming where a candidate was found.
fn source_id(source: &RecoverySource) -> &'static str {
    match source {
        RecoverySource::RecycleBin => "cli-recover-source-recycle-bin",
        RecoverySource::ShadowCopy => "cli-recover-source-shadow-copy",
        RecoverySource::FileSystemEntry { .. } => "cli-recover-source-entry",
        RecoverySource::Carved { .. } => "cli-recover-source-carved",
    } // End of match source.
} // End of fn source_id.

/// The dry-run list: every selected item with its size, condition, verification and planned
/// destination, and that nothing was written.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_preview(
    confirmed: &ConfirmedRecoveryPlan,
    localizer: &Localizer,
) -> Result<String, CliError> {
    let folder: String = confirmed
        .plan()
        .destination_folder
        .to_string_lossy()
        .into_owned();
    let mut lines: Vec<String> = vec![line(
        localizer,
        "cli-recover-preview-title",
        &[("plan", confirmed.plan().id.0.clone()), ("folder", folder)],
    )];

    for item in confirmed.selected_items() {
        lines.push(line(
            localizer,
            "cli-recover-preview-item",
            &[
                ("id", item.candidate.0.to_string()),
                ("path", item.display_path.to_string_lossy()),
                ("size", format_bytes(item.size)),
                (
                    "condition",
                    render(localizer, &condition_message(item.condition)),
                ),
                (
                    "verification",
                    render(
                        localizer,
                        &verification_message(item.verification, item.condition),
                    ),
                ),
                (
                    "destination",
                    item.destination.to_string_lossy().into_owned(),
                ),
            ],
        ));
    } // End of for item.

    lines.push(localizer.text("cli-recover-preview-nothing-written"));
    Ok(lines.join("\n"))
} // End of fn render_preview.

/// The restore result: one line per item and the totals.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_summary(summary: &RestoreSummary, localizer: &Localizer) -> Result<String, CliError> {
    let mut lines: Vec<String> = summary
        .results
        .iter()
        .map(|result| {
            line(
                localizer,
                "cli-recover-result-item",
                &[
                    ("id", result.candidate.0.to_string()),
                    (
                        "outcome",
                        render(localizer, &outcome_message(&result.outcome)),
                    ),
                ],
            )
        })
        .collect();

    lines.push(line(
        localizer,
        "cli-recover-result-totals",
        &[
            ("files", summary.files_written.to_string()),
            ("bytes", format_bytes(summary.bytes_written)),
        ],
    ));
    Ok(lines.join("\n"))
} // End of fn render_summary.

/// The image file, its size, hash and sidecar.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn render_image(
    image: &Path,
    sidecar: &Path,
    copied: &ImageCopy,
    localizer: &Localizer,
) -> Result<String, CliError> {
    Ok(line(
        localizer,
        "cli-recover-image-done",
        &[
            ("path", image.to_string_lossy().into_owned()),
            ("size", format_bytes(copied.bytes)),
            ("sha256", copied.sha256.clone()),
            ("sidecar", sidecar.to_string_lossy().into_owned()),
        ],
    ))
} // End of fn render_image.

/// The elevation notice: what will run as administrator and why.
#[must_use]
pub fn render_notice(operation: &str, reason: &str, localizer: &Localizer) -> String {
    line(
        localizer,
        "cli-recover-elevation-notice",
        &[
            ("operation", operation.to_owned()),
            ("reason", reason.to_owned()),
        ],
    )
} // End of fn render_notice.
