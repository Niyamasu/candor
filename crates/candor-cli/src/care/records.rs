//! `candor history`, `candor report`, `candor exclude` and `candor audit verify`.

use std::path::{Path, PathBuf};

use candor_core::audit::verify::{AuditProblem, AuditProblemKind};
use candor_core::audit::{AuditHash, AuditVerifyReport, verify_dir};
use candor_core::cleaning::ExclusionList;
use candor_core::cleaning::exclusions::{
    EXCLUSIONS_SCHEMA_VERSION, ExclusionFile, ExclusionScope, PathExclusion, RuleExclusion,
};
use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::history::{HistoryKind, HistoryRecord};
use candor_core::report::REPORT_SCHEMA_VERSION;
use candor_core::report::html_report::{HTML_TITLE_ID, markdown_to_html};
use candor_os::Message;
use serde::Serialize;

use super::{
    CareContext, Finish, emit, existing_history, history_records, load_exclusions, write_file,
};
use crate::care_args::{
    AuditArgs, ExcludeAction, ExcludeArgs, HistoryArgs, ReportArgs, ReportFormat,
};
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::scan_text::TextOut;
use crate::text::{line, render, render_value};
use crate::units::{format_bytes, format_date};

/// The JSON document of `candor history --json`.
#[derive(Debug, Serialize)]
struct HistoryDocument<'a> {
    schema_version: u32,
    records: &'a [HistoryRecord],
} // End of struct HistoryDocument.

/// The JSON document of `candor audit verify --json`.
#[derive(Debug, Serialize)]
struct AuditDocument {
    schema_version: u32,
    intact: bool,
    records: u64,
    files: Vec<JsonPath>,
    problems: Vec<AuditProblemRow>,
} // End of struct AuditDocument.

/// A path written losslessly (text, or UTF-16 units when it is not valid Unicode).
#[derive(Debug, Serialize)]
#[serde(transparent)]
struct JsonPath(#[serde(serialize_with = "candor_core::cleaning::wide_path::serialize")] PathBuf);

/// One audit problem as JSON: where, and the message id that explains it.
#[derive(Debug, Serialize)]
struct AuditProblemRow {
    #[serde(serialize_with = "candor_core::cleaning::wide_path::serialize")]
    path: PathBuf,
    line: u64,
    message_id: String,
} // End of struct AuditProblemRow.

/// `candor history`: the records, newest last. Read-only: no database is created.
///
/// # Errors
///
/// History errors.
pub fn history(args: &HistoryArgs, context: &mut CareContext<'_>) -> Result<Finish, CliError> {
    let records: Vec<HistoryRecord> = history_records(context.data, args.kind)?;
    let text: String = match args.format {
        ReportFormat::Json => serde_json::to_string_pretty(&HistoryDocument {
            schema_version: REPORT_SCHEMA_VERSION,
            records: &records,
        })?,
        ReportFormat::Text | ReportFormat::Markdown | ReportFormat::Html => {
            history_text(&records, context.localizer)
        }
    }; // End of match format.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn history.

/// `candor report ID`: prints the saved report of a history record.
///
/// # Errors
///
/// [`CliError::HistoryNotFound`], [`CliError::NoReport`] and read errors.
pub fn report(args: &ReportArgs, context: &mut CareContext<'_>) -> Result<Finish, CliError> {
    let Some(store) = existing_history(context.data)? else {
        return Err(CliError::HistoryNotFound { id: args.id });
    }; // End of let-else store.
    let Some(record) = store.get(args.id)? else {
        return Err(CliError::HistoryNotFound { id: args.id });
    }; // End of let-else record.
    let wanted: &str = match args.format {
        ReportFormat::Json => "json",
        ReportFormat::Text | ReportFormat::Markdown | ReportFormat::Html => "md",
    }; // End of match format.
    let path: &PathBuf = record
        .report_paths
        .iter()
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == wanted)
        })
        .ok_or(CliError::NoReport { id: args.id })?;
    let saved: String =
        std::fs::read_to_string(path).map_err(|source| CliError::read_file(path, source))?;
    let is_html = args.format == ReportFormat::Html;
    let text: String = if is_html {
        let fallback_title: String = render(context.localizer, &Message::new(HTML_TITLE_ID));

        let language: String = context.localizer.language_tag();

        markdown_to_html(&saved, &fallback_title, &language)
    } else {
        saved
    }; // End of if is_html.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn report.

/// `candor exclude list|add|remove`.
///
/// # Errors
///
/// Exclusion parse and write errors; [`CliError::Target`] for a path that cannot be made
/// absolute.
pub fn exclude(args: &ExcludeArgs, context: &mut CareContext<'_>) -> Result<Finish, CliError> {
    let list: ExclusionList = load_exclusions(context.data)?;
    let mut file: ExclusionFile = list.file().clone();
    let message_id: &'static str = match &args.action {
        ExcludeAction::List => {
            let text: String = exclusions_text(&file, context.localizer);

            emit(context.out, &text)?;
            return Ok(Finish::Done);
        }
        ExcludeAction::AddPath { path, exact } => add_path(&mut file, path, *exact)?,
        ExcludeAction::AddRule { id } => add_rule(&mut file, id),
        ExcludeAction::RemovePath { path } => remove_path(&mut file, path)?,
        ExcludeAction::RemoveRule { id } => remove_rule(&mut file, id),
    }; // End of match action.

    file.schema_version = EXCLUSIONS_SCHEMA_VERSION;

    let updated: ExclusionList = ExclusionList::from_file(file)?;
    let toml_text: String = updated.to_toml()?;
    let path: PathBuf = context.data.exclusions();

    write_file(&path, &toml_text)?;
    emit(
        context.out,
        &line(
            context.localizer,
            message_id,
            &[("file", path.display().to_string())],
        ),
    )?;
    Ok(Finish::Done)
} // End of fn exclude.

/// `candor audit verify`: recomputes the hash chain and compares its head with the last head
/// recorded in history (a rebuilt chain would differ). Problems end with exit code 1.
///
/// # Errors
///
/// Audit read and history errors.
pub fn audit_verify(args: &AuditArgs, context: &mut CareContext<'_>) -> Result<Finish, CliError> {
    let dir: PathBuf = context.data.audit();
    let mut report: AuditVerifyReport = verify_dir(&dir)?;
    let recorded: Option<AuditHash> = last_recorded_head(context)?;
    // The head kept in history must still be in the chain. Records after it are not
    // tampering: a crash between an audit write and its history record leaves some.
    let records_after: Option<u64> = recorded.and_then(|head| report.records_after(&head));
    let is_head_missing = recorded.is_some() && records_after.is_none();

    if is_head_missing {
        let path: PathBuf = report.files.last().cloned().unwrap_or_else(|| dir.clone());

        report.problems.push(AuditProblem {
            path,
            line: 0,
            kind: AuditProblemKind::HeadMismatch,
        });
    } // End of if is_head_missing.

    let mut text: String = match args.format {
        ReportFormat::Json => serde_json::to_string_pretty(&audit_document(&report))?,
        ReportFormat::Text | ReportFormat::Markdown | ReportFormat::Html => {
            audit_text(&report, context.localizer)
        }
    }; // End of match format.
    let has_newer_records = records_after.is_some_and(|count| count > 0);
    let is_text = !matches!(args.format, ReportFormat::Json);

    if has_newer_records && is_text {
        let count: String = records_after.unwrap_or_default().to_string();
        let note: String = line(
            context.localizer,
            "cli-audit-records-after-history",
            &[("count", count)],
        );

        text.push_str(&note);
        text.push('\n');
    } // End of if has_newer_records.

    emit(context.out, &text)?;
    Ok(if report.is_intact() {
        Finish::Done
    } else {
        Finish::Problems
    })
} // End of fn audit_verify.

/// The newest audit head kept in history, if any.
fn last_recorded_head(context: &CareContext<'_>) -> Result<Option<AuditHash>, CliError> {
    let records: Vec<HistoryRecord> = history_records(context.data, None)?;
    let newest: Option<AuditHash> = records
        .iter()
        .filter_map(|record| record.audit_head.map(|head| (record.id, head)))
        .max_by_key(|(id, _)| *id)
        .map(|(_, head)| head);

    Ok(newest)
} // End of fn last_recorded_head.

/// The history as text.
fn history_text(records: &[HistoryRecord], localizer: &Localizer) -> String {
    let mut out = TextOut::default();

    out.line(&localizer.text("cli-history-title"));

    let is_empty = records.is_empty();

    if is_empty {
        out.line(&localizer.text("cli-history-none"));
    } // End of if is_empty.

    for record in records {
        let date: String =
            format_date(record.started_at).unwrap_or_else(|| localizer.text("cli-value-unknown"));

        out.line(&line(
            localizer,
            "cli-history-record",
            &[
                ("id", record.id.to_string()),
                ("kind", localizer.text(kind_id(record.kind))),
                ("date", date),
                ("items", record.items_done.to_string()),
            ],
        ));

        for measurement in &record.measurements {
            let freed: String = measurement.freed_bytes().map_or_else(
                || localizer.text("cli-value-unknown"),
                |bytes| bytes.to_string(),
            );

            out.line(&line(
                localizer,
                "cli-history-space",
                &[
                    (
                        "volume",
                        measurement.before.volume_root.display().to_string(),
                    ),
                    ("before", format_bytes(measurement.before.free_bytes)),
                    ("freed", freed),
                ],
            ));
        } // End of for measurement.
    } // End of for record.

    out.into_text()
} // End of fn history_text.

/// The message id of a history kind.
fn kind_id(kind: HistoryKind) -> &'static str {
    match kind {
        HistoryKind::Scan => "cli-history-kind-scan",
        HistoryKind::ScheduledScan => "cli-history-kind-scheduled-scan",
        HistoryKind::Cleanup => "cli-history-kind-cleanup",
        HistoryKind::Restore => "cli-history-kind-restore",
        HistoryKind::Purge => "cli-history-kind-purge",
        HistoryKind::Recovery => "cli-history-kind-recovery",
        _ => "cli-history-kind-other",
    } // End of match kind.
} // End of fn kind_id.

/// The exclusion list as text.
fn exclusions_text(file: &ExclusionFile, localizer: &Localizer) -> String {
    let mut out = TextOut::default();

    out.line(&localizer.text("cli-exclude-title"));

    let is_empty = file.paths.is_empty() && file.rules.is_empty() && file.files.is_empty();

    if is_empty {
        out.line(&localizer.text("cli-exclude-none"));
    } // End of if is_empty.

    for entry in &file.paths {
        let scope_id: &'static str = match entry.scope {
            ExclusionScope::Exact => "cli-exclude-scope-exact",
            ExclusionScope::Subtree => "cli-exclude-scope-subtree",
        }; // End of match scope.

        out.line(&line(
            localizer,
            "cli-exclude-path",
            &[
                ("path", entry.path.display().to_string()),
                ("scope", localizer.text(scope_id)),
            ],
        ));
    } // End of for entry.

    for rule in &file.rules {
        out.line(&line(
            localizer,
            "cli-exclude-rule",
            &[("id", rule.id.clone())],
        ));
    } // End of for rule.

    for key in &file.files {
        out.line(&line(
            localizer,
            "cli-exclude-file-key",
            &[("key", key.key.clone())],
        ));
    } // End of for key.

    out.into_text()
} // End of fn exclusions_text.

/// Adds a path entry (replacing one for the same path).
fn add_path(file: &mut ExclusionFile, path: &Path, exact: bool) -> Result<&'static str, CliError> {
    let absolute: PathBuf = absolute(path)?;
    let scope: ExclusionScope = if exact {
        ExclusionScope::Exact
    } else {
        ExclusionScope::Subtree
    }; // End of if exact.
    let key = ComparablePath::new(&absolute);

    file.paths
        .retain(|entry| ComparablePath::new(&entry.path) != key);
    file.paths.push(PathExclusion {
        path: absolute,
        scope,
    });
    Ok("cli-exclude-added")
} // End of fn add_path.

/// Adds a rule entry once.
fn add_rule(file: &mut ExclusionFile, id: &str) -> &'static str {
    let is_new = !file.rules.iter().any(|rule| rule.id == id);

    if is_new {
        file.rules.push(RuleExclusion { id: id.to_owned() });
    } // End of if is_new.

    "cli-exclude-added"
} // End of fn add_rule.

/// Removes a path entry (any spelling of the same path).
fn remove_path(file: &mut ExclusionFile, path: &Path) -> Result<&'static str, CliError> {
    let key = ComparablePath::new(&absolute(path)?);
    let before: usize = file.paths.len();

    file.paths
        .retain(|entry| ComparablePath::new(&entry.path) != key);

    Ok(removed_id(before, file.paths.len()))
} // End of fn remove_path.

/// Removes a rule entry.
fn remove_rule(file: &mut ExclusionFile, id: &str) -> &'static str {
    let before: usize = file.rules.len();

    file.rules.retain(|rule| rule.id != id);

    removed_id(before, file.rules.len())
} // End of fn remove_rule.

/// "Removed" or "was not in the list".
fn removed_id(before: usize, after: usize) -> &'static str {
    let was_removed = after < before;

    if was_removed {
        "cli-exclude-removed"
    } else {
        "cli-exclude-not-found"
    } // End of if was_removed.
} // End of fn removed_id.

/// Makes `path` absolute without touching the file system.
fn absolute(path: &Path) -> Result<PathBuf, CliError> {
    std::path::absolute(path).map_err(|source| CliError::Target {
        path: path.to_path_buf(),
        source,
    })
} // End of fn absolute.

/// The audit check as text.
fn audit_text(report: &AuditVerifyReport, localizer: &Localizer) -> String {
    let mut out = TextOut::default();

    out.line(&render(localizer, &report.summary_message()));

    for problem in &report.problems {
        out.line(&line(
            localizer,
            "cli-audit-problem",
            &[
                ("path", problem.path.display().to_string()),
                ("line", problem.line.to_string()),
                ("problem", render_value(localizer, problem)),
            ],
        ));
    } // End of for problem.

    out.into_text()
} // End of fn audit_text.

/// The audit check as JSON.
fn audit_document(report: &AuditVerifyReport) -> AuditDocument {
    let problems: Vec<AuditProblemRow> = report
        .problems
        .iter()
        .map(|problem| AuditProblemRow {
            path: problem.path.clone(),
            line: problem.line,
            message_id: candor_os::ToMessage::to_message(problem).id().to_owned(),
        })
        .collect();

    AuditDocument {
        schema_version: REPORT_SCHEMA_VERSION,
        intact: report.is_intact(),
        records: report.records,
        files: report.files.iter().cloned().map(JsonPath).collect(),
        problems,
    }
} // End of fn audit_document.
