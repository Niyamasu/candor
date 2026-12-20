//! `candor scan --report-only --profile NAME`: the scheduled scan (PLAN.md "Scheduled
//! scans"). It reads the scan profile `<data dir>\profiles\NAME.toml`, scans its target
//! read-only, and records the result: the JSON report and the text report in the reports
//! folder, a `scheduled-scan` history record that `candor report ID [--html]` prints, and the
//! per-type totals that the file-type trends read. It never plans or changes anything.
//!
//! ```toml
//! schema_version = 1
//! target = 'D:\'   # a folder or a drive root
//! top = 20         # optional: rows per list
//! ```
//!
//! The plan names `--profile <name>` without defining a profile; this file format is the
//! interim definition (listed in PROGRESS.md under "Needs your decision").

use std::path::PathBuf;

use candor_core::history::{HistoryKind, HistoryRecord, HistoryStore};
use candor_core::schedule::is_valid_profile_name;
use candor_core::storage::aggregate::TypeTotal;
use candor_os::FileTime;
use serde::Deserialize;

use crate::care::{open_history, write_file};
use crate::data_dir::DataDir;
use crate::error::{CliError, ProfileProblem};
use crate::i18n::Localizer;
use crate::scan_report::{RANKING_BASIS, RunState, ScanReport};
use crate::scan_text::render_scan;

/// The profiles folder name inside the data folder.
pub const PROFILES_DIR: &str = "profiles";

/// The profile file schema this build reads.
pub const PROFILE_SCHEMA_VERSION: u32 = 1;

/// The largest profile file read (a profile is a few lines).
pub const MAX_PROFILE_BYTES: u64 = 64 * 1024;

/// One saved scan profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanProfile {
    /// The file's schema version ([`PROFILE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// The folder or drive the scheduled scan reads.
    pub target: PathBuf,
    /// Rows per list, when not the default.
    #[serde(default)]
    pub top: Option<usize>,
} // End of struct ScanProfile.

/// What a report-only run recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportOnlyRecord {
    /// The history record id (`candor report ID`).
    pub history_id: i64,
    /// The JSON and text reports written.
    pub report_paths: Vec<PathBuf>,
} // End of struct ReportOnlyRecord.

/// The profile file of `name` in `data`.
///
/// # Errors
///
/// [`CliError::ScanProfile`] when `name` is not a valid profile name (it would otherwise name
/// a path).
pub fn profile_path(data: &DataDir, name: &str) -> Result<PathBuf, CliError> {
    let is_valid = is_valid_profile_name(name);

    if !is_valid {
        return Err(CliError::ScanProfile {
            name: name.to_owned(),
            problem: ProfileProblem::BadName,
        });
    } // End of if not is_valid.

    let file_name: String = format!("{name}.toml");

    Ok(data.root().join(PROFILES_DIR).join(file_name))
} // End of fn profile_path.

/// Loads the scan profile `name` from `data`.
///
/// # Errors
///
/// [`CliError::ReadFile`] when the file cannot be read; [`CliError::ScanProfile`] for an
/// invalid name, a file over [`MAX_PROFILE_BYTES`], a parse error, another schema version or a
/// relative target.
pub fn load_scan_profile(data: &DataDir, name: &str) -> Result<ScanProfile, CliError> {
    let path: PathBuf = profile_path(data, name)?;
    let refused = |problem: ProfileProblem| CliError::ScanProfile {
        name: name.to_owned(),
        problem,
    };
    let size: u64 = std::fs::metadata(&path)
        .map_err(|source| CliError::read_file(&path, source))?
        .len();
    let is_too_large = size > MAX_PROFILE_BYTES;

    if is_too_large {
        return Err(refused(ProfileProblem::TooLarge));
    } // End of if is_too_large.

    let text: String =
        std::fs::read_to_string(&path).map_err(|source| CliError::read_file(&path, source))?;
    // The parser's English detail is dropped on purpose: the user sees the localized cause.
    let profile: ScanProfile =
        toml::from_str(&text).map_err(|_| refused(ProfileProblem::NotValid))?;
    let is_wrong_version = profile.schema_version != PROFILE_SCHEMA_VERSION;
    let is_relative = !profile.target.is_absolute();

    if is_wrong_version {
        return Err(refused(ProfileProblem::WrongVersion));
    } // End of if is_wrong_version.

    if is_relative {
        return Err(refused(ProfileProblem::RelativeTarget));
    } // End of if is_relative.

    Ok(profile)
} // End of fn load_scan_profile.

/// Records a finished report-only scan: writes its JSON and text reports, then inserts a
/// [`HistoryKind::ScheduledScan`] record naming them together with EVERY file type's totals
/// (not only the report's top rows), scoped to the scanned target, in one transaction. A
/// cancelled scan stores no type totals: partial totals would show false drops in the trends.
///
/// # Errors
///
/// File, JSON, text and history errors.
pub fn record_report_only(
    report: &ScanReport,
    data: &DataDir,
    localizer: &Localizer,
    started_at: FileTime,
    finished_at: FileTime,
) -> Result<ReportOnlyRecord, CliError> {
    let report_paths: Vec<PathBuf> = write_reports(report, data, localizer, started_at)?;
    let record = HistoryRecord {
        id: 0,
        kind: HistoryKind::ScheduledScan,
        started_at,
        finished_at,
        plan_hash: None,
        rules: Vec::new(),
        items_done: 0,
        measurements: Vec::new(),
        report_paths: report_paths.clone(),
        audit_head: None,
        limitations: Vec::new(),
    };
    let mut store: HistoryStore = open_history(data)?;
    let totals: &[TypeTotal] = trend_totals(report);
    let history_id: i64 =
        store.insert_scan_with_samples(&record, &report.target, totals, RANKING_BASIS)?;

    Ok(ReportOnlyRecord {
        history_id,
        report_paths,
    })
} // End of fn record_report_only.

/// Writes `scan-<time>.json` and `scan-<time>.md` (the text rendering) in the reports folder.
fn write_reports(
    report: &ScanReport,
    data: &DataDir,
    localizer: &Localizer,
    started_at: FileTime,
) -> Result<Vec<PathBuf>, CliError> {
    let stem: String = format!("scan-{:016x}", started_at.0);
    let reports: PathBuf = data.reports();
    let json_path: PathBuf = reports.join(format!("{stem}.json"));
    let text_path: PathBuf = reports.join(format!("{stem}.md"));
    let json: String = serde_json::to_string_pretty(report)?;
    let text: String = render_scan(report, localizer)?;

    write_file(&json_path, &json)?;
    write_file(&text_path, &text)?;
    Ok(vec![json_path, text_path])
} // End of fn write_reports.

/// The type totals a finished scan stores for the trends: all of them, or none when the scan
/// did not complete.
fn trend_totals(report: &ScanReport) -> &[TypeTotal] {
    let is_complete = report.status == RunState::Completed;

    if is_complete {
        &report.all_type_totals
    } else {
        &[]
    } // End of if is_complete.
} // End of fn trend_totals.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_testkit::Sandbox;

    fn data(sandbox: &Sandbox) -> DataDir {
        DataDir::resolve(Some(&sandbox.path().join("data")), None).unwrap()
    } // End of fn data.

    fn write_profile(data: &DataDir, name: &str, text: &str) {
        let path = profile_path(data, name).unwrap();

        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    } // End of fn write_profile.

    #[test]
    fn loads_a_valid_profile() {
        let sandbox = Sandbox::new("p5-scan-profile-ok").unwrap();
        let data = data(&sandbox);

        write_profile(
            &data,
            "home",
            "schema_version = 1\ntarget = 'D:\\\\'\ntop = 5\n",
        );

        let profile = load_scan_profile(&data, "home").unwrap();

        assert_eq!(profile.target, PathBuf::from(r"D:\"));
        assert_eq!(profile.top, Some(5));
    } // End of fn loads_a_valid_profile.

    #[test]
    fn refuses_bad_names_versions_fields_and_relative_targets() {
        let sandbox = Sandbox::new("p5-scan-profile-bad").unwrap();
        let data = data(&sandbox);

        write_profile(&data, "v2", "schema_version = 2\ntarget = 'D:\\\\'\n");
        write_profile(
            &data,
            "extra",
            "schema_version = 1\ntarget = 'D:\\\\'\nrun = true\n",
        );
        write_profile(&data, "relative", "schema_version = 1\ntarget = 'x'\n");

        let cases: [(&str, ProfileProblem); 5] = [
            ("v2", ProfileProblem::WrongVersion),
            ("extra", ProfileProblem::NotValid),
            ("relative", ProfileProblem::RelativeTarget),
            ("..\\x", ProfileProblem::BadName),
            ("-x", ProfileProblem::BadName),
        ];

        for (name, expected) in cases {
            let result = load_scan_profile(&data, name);

            assert!(
                matches!(result, Err(CliError::ScanProfile { problem, .. }) if problem == expected),
                "{name}: {result:?}"
            );
        } // End of for name.

        let missing = load_scan_profile(&data, "missing");

        assert!(
            matches!(missing, Err(CliError::ReadFile { .. })),
            "{missing:?}"
        );
    } // End of fn refuses_bad_names_versions_fields_and_relative_targets.
} // End of mod tests.
