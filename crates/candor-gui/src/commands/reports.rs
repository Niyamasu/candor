//! The Reports page: the self-contained HTML report of the last plan or execution, and
//! file-type trends from scan history.

use std::path::PathBuf;

use candor_core::history::{HistoryStore, ScanTypeSample};
use candor_core::report::html_report::{execution_to_html, plan_to_html};
use candor_core::report::trends::{self, TrendPoint, TypeTrend};
use candor_core::report::{MessageFormatter, ReportError};
use candor_os::{FileTime, Message, OsOperation};
use serde::{Deserialize, Serialize};

use crate::commands::session::{
    HISTORY_FILE, core_error, data_path, io_error, message_error, rfc3339, run_blocking,
};
use crate::error::GuiError;
use crate::state::{GuiState, lock};
use crate::text::GuiText;

/// The message id when the requested report has nothing to show yet.
pub const NO_REPORT_ID: &str = "gui-error-no-report";

/// Which report to render.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportKind {
    /// The last plan built.
    Plan,
    /// The last execution.
    Execution,
} // End of enum ReportKind.

/// One point of a trend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrendPointView {
    /// When the scan finished (UTC, RFC 3339).
    pub finished_at: String,
    /// The bytes of the type in that scan.
    pub bytes: u64,
} // End of struct TrendPointView.

/// The trend of one file type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrendView {
    /// The extension (lowercase, without the dot; empty for none).
    pub extension: String,
    /// The points, oldest first.
    pub points: Vec<TrendPointView>,
} // End of struct TrendView.

/// Renders report messages through the GUI's Fluent text.
#[derive(Debug, Clone, Copy)]
pub struct GuiFormatter<'a>(pub &'a GuiText);

impl MessageFormatter for GuiFormatter<'_> {
    fn format(&self, message: &Message) -> Result<String, ReportError> {
        self.0.render(message).map_err(|_| ReportError::Text {
            id: message.id().to_owned(),
        })
    } // End of fn format.
} // End of impl MessageFormatter for GuiFormatter.

/// The HTML report of `kind` (one self-contained document the frontend saves as a file).
///
/// # Errors
///
/// [`GuiError`] when there is nothing to report or rendering fails.
#[tauri::command]
pub async fn report_html(app: tauri::AppHandle, kind: ReportKind) -> Result<String, GuiError> {
    run_blocking(app, move |state| html_of(state, kind)).await
} // End of fn report_html.

/// The `top` file types by size and their history.
///
/// # Errors
///
/// [`GuiError`] when the history cannot be read.
#[tauri::command]
pub async fn type_trends(app: tauri::AppHandle, top: u32) -> Result<Vec<TrendView>, GuiError> {
    run_blocking(app, move |state| trends_of(state, top)).await
} // End of fn type_trends.

/// Renders the report of the last plan or execution of this session.
///
/// # Errors
///
/// [`GuiError`] `gui-error-no-report` when there is nothing to report; the report error when
/// a message cannot be rendered.
pub fn html_of(state: &GuiState, kind: ReportKind) -> Result<String, GuiError> {
    let text: &GuiText = &state.text;
    let formatter = GuiFormatter(text);
    let session = lock(&state.actions);
    let rendered: Option<Result<String, ReportError>> = match kind {
        ReportKind::Plan => session
            .last_plan
            .as_ref()
            .map(|plan| plan_to_html(plan, &formatter)),
        ReportKind::Execution => session
            .last_execution
            .as_ref()
            .map(|(confirmed, summary)| execution_to_html(confirmed, summary, &formatter)),
    }; // End of match kind.

    match rendered {
        Some(Ok(html)) => Ok(html),
        Some(Err(error)) => Err(core_error(text, error)),
        None => Err(message_error(text, NO_REPORT_ID)),
    } // End of match rendered.
} // End of fn html_of.

/// The trends of the `top` file types (largest in their latest scan first); none when there
/// is no history yet.
///
/// # Errors
///
/// [`GuiError`] when the history exists but cannot be read.
pub fn trends_of(state: &GuiState, top: u32) -> Result<Vec<TrendView>, GuiError> {
    let samples: Vec<ScanTypeSample> = read_type_samples(state)?;
    let limit: usize = usize::try_from(top).unwrap_or(usize::MAX);
    let found: Vec<TypeTrend> = trends::type_trends(&samples, limit);

    Ok(found.iter().map(trend_view).collect())
} // End of fn trends_of.

/// Every type sample in history (none when the database does not exist; it is never created
/// by a read).
fn read_type_samples(state: &GuiState) -> Result<Vec<ScanTypeSample>, GuiError> {
    let text: &GuiText = &state.text;
    let path: PathBuf = data_path(state, HISTORY_FILE);
    let exists: bool = path
        .try_exists()
        .map_err(|source| io_error(text, OsOperation::ProbePath, &path, source))?;

    if !exists {
        return Ok(Vec::new());
    } // End of if not exists.

    let store: HistoryStore = HistoryStore::open(&path).map_err(|error| core_error(text, error))?;

    store
        .type_samples(FileTime(0), FileTime(u64::MAX))
        .map_err(|error| core_error(text, error))
} // End of fn read_type_samples.

/// The view of one trend.
fn trend_view(trend: &TypeTrend) -> TrendView {
    TrendView {
        extension: trend.type_key.clone(),
        points: trend.points.iter().map(point_view).collect(),
    }
} // End of fn trend_view.

/// The view of one trend point.
fn point_view(point: &TrendPoint) -> TrendPointView {
    TrendPointView {
        finished_at: rfc3339(point.scanned_at),
        bytes: point.bytes,
    }
} // End of fn point_view.

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::commands::plan::{build_plan, execute_plan};
    use crate::commands::session::test_rig::{Rig, write};
    use candor_core::history::{HistoryKind, HistoryRecord};

    /// Asserts `html` carries no script and no external URL.
    fn assert_offline(html: &str) {
        let lower: String = html.to_ascii_lowercase();

        assert!(lower.starts_with("<!doctype html"), "{html}");
        assert!(!lower.contains("<script"), "{html}");
        assert!(!lower.contains("http:"), "{html}");
        assert!(!lower.contains("https:"), "{html}");
        assert!(!lower.contains("//"), "no protocol-relative URL: {html}");
    } // End of fn assert_offline.

    #[test]
    fn report_html_has_no_script_and_no_url_and_escapes_paths() {
        let rig = Rig::new("gui-report-html");
        let file = rig.temp().join("a&b'c.tmp");

        write(&file, "old bytes");

        let missing = html_of(&rig.state, ReportKind::Plan).unwrap_err();
        let view = build_plan(&rig.state, &["win.user-temp".to_owned()]).unwrap();
        let plan_html = html_of(&rig.state, ReportKind::Plan).unwrap();
        let no_run = html_of(&rig.state, ReportKind::Execution).unwrap_err();
        let indexes: Vec<u32> = view.items.iter().map(|item| item.index).collect();

        execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &indexes, true).unwrap();
        execute_plan(&rig.state, &view.plan_id, &view.plan_hash, &indexes, false).unwrap();

        let run_html = html_of(&rig.state, ReportKind::Execution).unwrap();

        assert_eq!(missing.message_id, NO_REPORT_ID);
        assert_eq!(no_run.message_id, NO_REPORT_ID);
        assert_offline(&plan_html);
        assert_offline(&run_html);
        assert!(
            !plan_html.contains("a&b'c"),
            "values are escaped: {plan_html}"
        );
        assert!(plan_html.contains("a&amp;b"), "{plan_html}");
    } // End of fn report_html_has_no_script_and_no_url_and_escapes_paths.

    /// A scan record finished at `at`.
    fn scan_record(at: u64) -> HistoryRecord {
        HistoryRecord {
            id: 0,
            kind: HistoryKind::Scan,
            started_at: FileTime(at),
            finished_at: FileTime(at),
            plan_hash: None,
            rules: Vec::new(),
            items_done: 0,
            measurements: Vec::new(),
            report_paths: Vec::new(),
            audit_head: None,
            limitations: Vec::new(),
        }
    } // End of fn scan_record.

    /// The sample of `type_key` in scan `history_id`.
    fn sample(history_id: i64, at: u64, type_key: &str, bytes: u64) -> ScanTypeSample {
        ScanTypeSample {
            history_id,
            scanned_at: FileTime(at),
            type_key: type_key.to_owned(),
            bytes,
            files: 1,
        }
    } // End of fn sample.

    #[test]
    fn trends_are_largest_latest_first_with_points_oldest_first() {
        let rig = Rig::new("gui-report-trends");
        let empty = trends_of(&rig.state, 5).unwrap();

        assert!(empty.is_empty());
        assert!(!rig.history_path().exists(), "a read never creates history");

        let earlier: u64 = 133_000_000_000_000_000;
        let later: u64 = earlier + 864_000_000_000;

        std::fs::create_dir_all(rig.history_path().parent().unwrap()).unwrap();

        let mut store = HistoryStore::open(&rig.history_path()).unwrap();
        let first: i64 = store.insert(&scan_record(earlier)).unwrap();
        let second: i64 = store.insert(&scan_record(later)).unwrap();

        // Inserted newest first: the order must come from the times, not the rows.
        store
            .insert_type_samples(&[
                sample(second, later, "iso", 500),
                sample(second, later, "log", 100),
            ])
            .unwrap();
        store
            .insert_type_samples(&[
                sample(first, earlier, "iso", 10),
                sample(first, earlier, "log", 300),
            ])
            .unwrap();
        drop(store);

        let both = trends_of(&rig.state, 2).unwrap();
        let top = trends_of(&rig.state, 1).unwrap();

        assert_eq!(both.len(), 2);
        assert_eq!(both[0].extension, "iso");
        assert_eq!(both[1].extension, "log");
        assert_eq!(both[0].points[0].bytes, 10);
        assert_eq!(both[0].points[1].bytes, 500);
        assert!(both[0].points[0].finished_at < both[0].points[1].finished_at);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].extension, "iso");
    } // End of fn trends_are_largest_latest_first_with_points_oldest_first.
} // End of mod tests.
