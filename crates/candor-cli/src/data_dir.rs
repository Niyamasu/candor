//! Where Candor keeps its own files: `%LOCALAPPDATA%\Candor` by default, or the folder given
//! with `--data-dir` (portable use and tests).
//!
//! ```text
//! <data dir>\exclusions.toml   the exclusion list
//! <data dir>\history.sqlite    the history database
//! <data dir>\audit\*.jsonl     the hash-chained audit log
//! <data dir>\logs\candor.*.log the diagnostic log (daily files)
//! <data dir>\plans\<id>.json   saved dry-run plans (what `clean run` confirms by hash)
//! <data dir>\reports\          JSON and Markdown reports of each run
//! ```

use std::path::{Path, PathBuf};

use candor_core::data_location::{DataLocation, DataLocationError, locate_data_location};

use crate::error::CliError;

/// The folder name under `%LOCALAPPDATA%`.
pub const DATA_DIR_NAME: &str = "Candor";
/// The exclusion list file name.
pub const EXCLUSIONS_FILE: &str = "exclusions.toml";
/// The history database file name.
pub const HISTORY_FILE: &str = "history.sqlite";

/// Candor's data folder and the paths inside it. Nothing is created until a command writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir {
    root: PathBuf,
} // End of struct DataDir.

impl DataDir {
    /// Uses `explicit` when given, else `<local_app_data>\Candor`.
    ///
    /// # Errors
    ///
    /// [`CliError::NoDataDir`] when neither is known; [`CliError::Target`] when the explicit
    /// folder cannot be made absolute.
    pub fn resolve(
        explicit: Option<&Path>,
        local_app_data: Option<PathBuf>,
    ) -> Result<Self, CliError> {
        let root: PathBuf = match (explicit, local_app_data) {
            (Some(folder), _) => absolute(folder)?,
            (None, Some(base)) => base.join(DATA_DIR_NAME),
            (None, None) => return Err(CliError::NoDataDir),
        }; // End of match explicit.

        Ok(Self { root })
    } // End of fn resolve.

    /// Uses `explicit` when given; else `<exe dir>\data` when `portable.marker` sits beside
    /// the executable at `exe_path` (the portable zip); else `<local_app_data>\Candor`.
    /// Only metadata is read; nothing is created.
    ///
    /// # Errors
    ///
    /// [`CliError::DataLocation`] when the marker check fails for a reason other than "not
    /// found" (guessing would silently move the data folder); [`CliError::NoDataDir`] when no
    /// folder is known or a deciding path is relative; [`CliError::Target`] as in
    /// [`DataDir::resolve`].
    pub fn locate(
        explicit: Option<&Path>,
        exe_path: Option<&Path>,
        local_app_data: Option<PathBuf>,
    ) -> Result<Self, CliError> {
        let has_explicit = explicit.is_some();
        let portable_candidate: Option<&Path> = exe_path.filter(|_| !has_explicit);
        let Some(exe) = portable_candidate else {
            return Self::resolve(explicit, local_app_data);
        }; // End of let-else exe.
        let located: Result<DataLocation, DataLocationError> =
            locate_data_location(exe, local_app_data.as_deref());

        match located {
            Ok(location) => Ok(Self {
                root: location.dir().to_path_buf(),
            }),
            Err(DataLocationError::MarkerUnreadable { path, source }) => {
                Err(CliError::DataLocation { path, source })
            }
            Err(_) => Err(CliError::NoDataDir),
        } // End of match located.
    } // End of fn locate.

    /// The data folder itself.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    } // End of fn root.

    /// The exclusion list file.
    #[must_use]
    pub fn exclusions(&self) -> PathBuf {
        self.root.join(EXCLUSIONS_FILE)
    } // End of fn exclusions.

    /// The history database.
    #[must_use]
    pub fn history(&self) -> PathBuf {
        self.root.join(HISTORY_FILE)
    } // End of fn history.

    /// The audit log folder.
    #[must_use]
    pub fn audit(&self) -> PathBuf {
        self.root.join("audit")
    } // End of fn audit.

    /// The diagnostic log folder.
    #[must_use]
    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    } // End of fn logs.

    /// The saved plans folder.
    #[must_use]
    pub fn plans(&self) -> PathBuf {
        self.root.join("plans")
    } // End of fn plans.

    /// The saved plan file of `plan_id` (the id is checked to be a plain file name first).
    ///
    /// # Errors
    ///
    /// [`CliError::PlanNotFound`] when the id holds a path separator, a dot-only name or a
    /// character Windows refuses in file names.
    pub fn plan_file(&self, plan_id: &str) -> Result<PathBuf, CliError> {
        let is_plain = is_plain_name(plan_id);

        if !is_plain {
            return Err(CliError::PlanNotFound {
                id: plan_id.to_owned(),
            });
        } // End of if not is_plain.

        let file_name: String = format!("{plan_id}.json");

        Ok(self.plans().join(file_name))
    } // End of fn plan_file.

    /// The reports folder.
    #[must_use]
    pub fn reports(&self) -> PathBuf {
        self.root.join("reports")
    } // End of fn reports.
} // End of impl DataDir.

/// Whether `name` can be used as one file name component.
fn is_plain_name(name: &str) -> bool {
    let is_empty = name.is_empty();
    let is_dots = name.chars().all(|character| character == '.');
    let has_bad_char = name.chars().any(|character| {
        matches!(
            character,
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
        )
    }) || name.chars().any(char::is_control);

    !is_empty && !is_dots && !has_bad_char
} // End of fn is_plain_name.

/// Makes `folder` absolute without touching the file system.
fn absolute(folder: &Path) -> Result<PathBuf, CliError> {
    std::path::absolute(folder).map_err(|source| CliError::Target {
        path: folder.to_path_buf(),
        source,
    })
} // End of fn absolute.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_marker_moves_the_data_folder_beside_the_executable() {
        let sandbox = candor_testkit::Sandbox::new("p5-data-dir-portable").unwrap();
        let exe_dir: PathBuf = sandbox.path().join("app");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::write(exe_dir.join("portable.marker"), b"").unwrap();
        let exe: PathBuf = exe_dir.join("candor.exe");

        let data = DataDir::locate(None, Some(&exe), Some(PathBuf::from(r"C:\L"))).unwrap();

        assert_eq!(data.root(), exe_dir.join("data"));
    } // End of fn portable_marker_moves_the_data_folder_beside_the_executable.

    #[test]
    fn without_marker_or_with_explicit_folder_the_profile_rules_apply() {
        let sandbox = candor_testkit::Sandbox::new("p5-data-dir-profile").unwrap();
        let exe: PathBuf = sandbox.path().join("candor.exe");
        let local: PathBuf = sandbox.path().join("local");

        let profile = DataDir::locate(None, Some(&exe), Some(local.clone())).unwrap();
        let explicit = DataDir::locate(Some(Path::new(r"D:\x")), Some(&exe), None).unwrap();
        let none = DataDir::locate(None, Some(&exe), None);

        assert_eq!(profile.root(), local.join("Candor"));
        assert_eq!(explicit.root(), Path::new(r"D:\x"));
        assert!(matches!(none, Err(CliError::NoDataDir)));
    } // End of fn without_marker_or_with_explicit_folder_the_profile_rules_apply.

    #[test]
    fn explicit_folder_wins_over_local_app_data() {
        let data =
            DataDir::resolve(Some(Path::new(r"D:\x")), Some(PathBuf::from(r"C:\L"))).unwrap();

        assert_eq!(data.root(), Path::new(r"D:\x"));
        assert_eq!(data.history(), Path::new(r"D:\x\history.sqlite"));
    } // End of fn explicit_folder_wins_over_local_app_data.

    #[test]
    fn default_is_candor_under_local_app_data() {
        let data = DataDir::resolve(None, Some(PathBuf::from(r"C:\L"))).unwrap();

        assert_eq!(data.exclusions(), Path::new(r"C:\L\Candor\exclusions.toml"));
    } // End of fn default_is_candor_under_local_app_data.

    #[test]
    fn no_folder_at_all_is_an_error() {
        let result = DataDir::resolve(None, None);

        assert!(matches!(result, Err(CliError::NoDataDir)));
    } // End of fn no_folder_at_all_is_an_error.

    #[test]
    fn plan_ids_cannot_leave_the_plans_folder() {
        let data = DataDir::resolve(Some(Path::new(r"D:\x")), None).unwrap();

        assert!(data.plan_file("my-plan").is_ok());

        for bad in ["", "..", r"..\x", "a/b", "c:x", "a\u{1}"] {
            assert!(
                matches!(data.plan_file(bad), Err(CliError::PlanNotFound { .. })),
                "{bad}"
            );
        } // End of for bad.
    } // End of fn plan_ids_cannot_leave_the_plans_folder.
} // End of mod tests.
