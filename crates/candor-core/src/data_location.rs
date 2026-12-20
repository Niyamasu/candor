//! Where Candor keeps its settings, logs, history and audit log (PLAN.md "Distribution":
//! "Portable zip ... With the marker beside the executable, settings, logs, history and
//! quarantine index go to a `data` folder there; otherwise to the user profile").
//!
//! ```text
//! portable:  <exe dir>\portable.marker present  ->  <exe dir>\data
//! installed: no marker                          ->  %LOCALAPPDATA%\Candor
//!
//! <data>\config.toml        settings (schedule included)
//! <data>\exclusions.toml    the exclusion list
//! <data>\history.sqlite     history: scans, cleanups, restores and quarantine purges
//! <data>\audit\*.jsonl      the hash-chained audit log
//! <data>\logs\              the diagnostic log
//! <data>\plans\, reports\   saved dry-run plans and run reports
//! ```
//!
//! The quarantined files themselves stay in the store on their own volume (moving them to the
//! data folder would copy across disks); what follows the data folder is the record of them,
//! the "quarantine index": history and audit log.
//!
//! [`resolve_data_location`] only decides; [`locate_data_location`] also looks for the marker
//! beside the executable. Neither creates a folder: the first command that writes does.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::config::CONFIG_FILE;

/// The marker file whose presence beside the executable selects portable mode.
pub const PORTABLE_MARKER: &str = "portable.marker";

/// The data folder name in portable mode (beside the executable).
pub const PORTABLE_DATA_DIR: &str = "data";

/// The product folder under `%LOCALAPPDATA%` in installed mode.
pub const PROFILE_DATA_DIR: &str = "Candor";

/// The exclusion list file name inside the data folder.
pub const EXCLUSIONS_FILE: &str = "exclusions.toml";

/// The history database file name inside the data folder.
pub const HISTORY_FILE: &str = "history.sqlite";

/// The audit log folder name inside the data folder.
pub const AUDIT_DIR: &str = "audit";

/// The diagnostic log folder name inside the data folder.
pub const LOGS_DIR: &str = "logs";

/// The saved dry-run plans folder name inside the data folder.
pub const PLANS_DIR: &str = "plans";

/// The run reports folder name inside the data folder.
pub const REPORTS_DIR: &str = "reports";

/// The chosen data folder and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataLocation {
    /// `portable.marker` sits beside the executable: `<exe dir>\data`.
    Portable(PathBuf),
    /// Installed: `%LOCALAPPDATA%\Candor`.
    Profile(PathBuf),
} // End of enum DataLocation.

impl DataLocation {
    /// The data folder.
    #[must_use]
    pub fn dir(&self) -> &Path {
        match self {
            Self::Portable(dir) | Self::Profile(dir) => dir,
        } // End of match self.
    } // End of fn dir.

    /// True in portable mode.
    #[must_use]
    pub fn is_portable(&self) -> bool {
        matches!(self, Self::Portable(_))
    } // End of fn is_portable.

    /// The settings file (`config.toml`).
    #[must_use]
    pub fn settings_file(&self) -> PathBuf {
        self.dir().join(CONFIG_FILE)
    } // End of fn settings_file.

    /// The exclusion list (`exclusions.toml`).
    #[must_use]
    pub fn exclusions_file(&self) -> PathBuf {
        self.dir().join(EXCLUSIONS_FILE)
    } // End of fn exclusions_file.

    /// The history database (scans, cleanups, restores from quarantine and purges).
    #[must_use]
    pub fn history_file(&self) -> PathBuf {
        self.dir().join(HISTORY_FILE)
    } // End of fn history_file.

    /// The audit log folder.
    #[must_use]
    pub fn audit_dir(&self) -> PathBuf {
        self.dir().join(AUDIT_DIR)
    } // End of fn audit_dir.

    /// The diagnostic log folder.
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.dir().join(LOGS_DIR)
    } // End of fn logs_dir.

    /// The saved dry-run plans folder.
    #[must_use]
    pub fn plans_dir(&self) -> PathBuf {
        self.dir().join(PLANS_DIR)
    } // End of fn plans_dir.

    /// The run reports folder.
    #[must_use]
    pub fn reports_dir(&self) -> PathBuf {
        self.dir().join(REPORTS_DIR)
    } // End of fn reports_dir.
} // End of impl DataLocation.

/// Why the data folder could not be located.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DataLocationError {
    /// The executable path has no parent folder (a bare drive root).
    #[error("the executable path {exe:?} has no parent folder")]
    NoExeFolder {
        /// The executable path as given.
        exe: PathBuf,
    },
    /// A path that decides the data folder is relative, so the folder would depend on the
    /// current directory.
    #[error("the path {path:?} is not absolute")]
    NotAbsolute {
        /// The relative path.
        path: PathBuf,
    },
    /// No marker, and the local application data folder is unknown.
    #[error("the local application data folder is unknown")]
    NoLocalAppData,
    /// The marker's presence could not be checked (for example access denied); guessing
    /// would silently move the data folder, so this is an error.
    #[error("could not check for the portable marker {path:?}")]
    MarkerUnreadable {
        /// The marker path.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
} // End of enum DataLocationError.

/// The data folder for an executable in `exe_dir`, given whether [`PORTABLE_MARKER`] exists
/// there and the user's local application data folder.
#[must_use]
pub fn resolve_data_location(
    exe_dir: &Path,
    has_marker: bool,
    local_app_data: &Path,
) -> DataLocation {
    if has_marker {
        DataLocation::Portable(portable_dir(exe_dir))
    } else {
        DataLocation::Profile(local_app_data.join(PROFILE_DATA_DIR))
    } // End of if has_marker.
} // End of fn resolve_data_location.

/// The marker path beside an executable in `exe_dir`.
#[must_use]
pub fn portable_marker_path(exe_dir: &Path) -> PathBuf {
    exe_dir.join(PORTABLE_MARKER)
} // End of fn portable_marker_path.

/// True when a file named [`PORTABLE_MARKER`] sits in `exe_dir` (a folder of that name does
/// not count). Reads metadata only; creates nothing.
///
/// # Errors
///
/// [`DataLocationError::MarkerUnreadable`] when the check fails for a reason other than "not
/// found".
pub fn has_portable_marker(exe_dir: &Path) -> Result<bool, DataLocationError> {
    let marker: PathBuf = portable_marker_path(exe_dir);

    match std::fs::metadata(&marker) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(source) if is_not_found(&source) => Ok(false),
        Err(source) => Err(DataLocationError::MarkerUnreadable {
            path: marker,
            source,
        }),
    } // End of match metadata.
} // End of fn has_portable_marker.

/// Locates the data folder of the executable at `exe_path` (absolute): `<exe dir>\data` when
/// the marker is there, else `<local_app_data>\Candor`. Portable mode does not need
/// `local_app_data`. Creates nothing.
///
/// # Errors
///
/// [`DataLocationError::NotAbsolute`] for a relative executable path or local application
/// data folder, [`DataLocationError::NoExeFolder`] for a drive root,
/// [`DataLocationError::NoLocalAppData`] when there is no marker and no local application
/// data folder, and [`DataLocationError::MarkerUnreadable`] when the marker check fails.
pub fn locate_data_location(
    exe_path: &Path,
    local_app_data: Option<&Path>,
) -> Result<DataLocation, DataLocationError> {
    require_absolute(exe_path)?;

    let exe_dir: &Path = exe_path
        .parent()
        .ok_or_else(|| DataLocationError::NoExeFolder {
            exe: exe_path.to_path_buf(),
        })?;
    let has_marker: bool = has_portable_marker(exe_dir)?;

    if has_marker {
        return Ok(DataLocation::Portable(portable_dir(exe_dir)));
    } // End of if has_marker.

    let local: &Path = local_app_data.ok_or(DataLocationError::NoLocalAppData)?;

    require_absolute(local)?;
    Ok(DataLocation::Profile(local.join(PROFILE_DATA_DIR)))
} // End of fn locate_data_location.

/// `<exe dir>\data`.
fn portable_dir(exe_dir: &Path) -> PathBuf {
    exe_dir.join(PORTABLE_DATA_DIR)
} // End of fn portable_dir.

/// Refuses a relative path.
fn require_absolute(path: &Path) -> Result<(), DataLocationError> {
    let is_relative = !path.is_absolute();

    if is_relative {
        return Err(DataLocationError::NotAbsolute {
            path: path.to_path_buf(),
        });
    } // End of if is_relative.

    Ok(())
} // End of fn require_absolute.

/// True for the "not found" I/O error.
fn is_not_found(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::NotFound
} // End of fn is_not_found.
