//! The errors a command can end with, and their Fluent messages.
//!
//! Every variant maps to a message id through [`ToMessage`]; front ends render that message
//! and never print the English `Display` text, which exists for logs and tests only.

use std::path::{Path, PathBuf};

use candor_core::CoreError;
use candor_core::audit::AuditError;
use candor_core::care::CareError;
use candor_core::cleaning::PlanError;
use candor_core::config::ConfigError;
use candor_core::disks::DiskError;
use candor_core::elevation::recovery_ops::RecoveryTargetRefusal;
use candor_core::execute::ExecuteError;
use candor_core::history::HistoryError;
use candor_core::logging::LoggingError;
use candor_core::privacy::PrivacyError;
use candor_core::quarantine::QuarantineError;
use candor_core::recovery::RecoveryError;
use candor_core::report::ReportError;
use candor_core::schedule::ScheduleError;
use candor_core::software::SoftwareError;
use candor_os::{Message, OsError, ToMessage};
use candor_rules::RuleSetError;

use crate::i18n::I18nError;

/// Why a command could not finish.
///
/// One unreadable path never becomes a `CliError`: it is an issue in the report. These are the
/// failures that stop a whole command.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CliError {
    /// The core refused the request or a worker failed.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// An OS call that the whole command depends on failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// A text could not be rendered.
    #[error(transparent)]
    I18n(#[from] I18nError),
    /// Writing to standard output failed.
    #[error("could not write the output: {0}")]
    Output(#[from] std::io::Error),
    /// The report could not be encoded as JSON.
    #[error("could not encode the JSON output: {0}")]
    Json(#[from] serde_json::Error),
    /// The scan target could not be turned into an absolute path.
    #[error("the scan target {path:?} cannot be used: {source}")]
    Target {
        /// The target as given.
        path: PathBuf,
        /// Why it could not be resolved.
        source: std::io::Error,
    },
    /// A file Candor needs could not be read.
    #[error("{path:?} could not be read: {source}")]
    ReadFile {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A file Candor keeps could not be written.
    #[error("{path:?} could not be written: {source}")]
    WriteFile {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The data folder (`%LOCALAPPDATA%\Candor`) is unknown.
    #[error("the data folder is unknown")]
    NoDataDir,
    /// No saved plan has this id.
    #[error("no saved plan has the id {id}")]
    PlanNotFound {
        /// The id as given.
        id: String,
    },
    /// A saved plan file is not a plan.
    #[error("the saved plan {path:?} cannot be read")]
    PlanUnreadable {
        /// The file.
        path: PathBuf,
    },
    /// No quarantine session has this id on the volumes searched.
    #[error("no quarantine session has the id {id}")]
    SessionNotFound {
        /// The id as given.
        id: String,
    },
    /// No history record has this id.
    #[error("no history record has the id {id}")]
    HistoryNotFound {
        /// The id as given.
        id: i64,
    },
    /// The history record has no saved report of the asked kind.
    #[error("history record {id} has no saved report")]
    NoReport {
        /// The history id.
        id: i64,
    },
    /// Nothing was selected, so there is nothing to run.
    #[error("no item is selected")]
    NothingSelected,
    /// `--rule` named a rule the rule file does not have.
    #[error("the rule file has no rule {id}")]
    UnknownRule {
        /// The id as given.
        id: String,
    },
    /// Selected items need administrator rights and `--allow-admin` was not given.
    #[error("items {items} need administrator rights")]
    NeedsAdmin {
        /// The item ids, comma-separated.
        items: String,
    },
    /// The diagnostic log could not be started.
    #[error(transparent)]
    Logging(#[from] LoggingError),
    /// The software inventory or an uninstall plan failed.
    #[error(transparent)]
    Software(#[from] SoftwareError),
    /// The disk report or the maintenance plan failed.
    #[error(transparent)]
    Disk(#[from] DiskError),
    /// A saved care plan belongs to another command (`startup`, `software` or `disks`).
    #[error("the saved plan {id} belongs to another command")]
    PlanKindMismatch {
        /// The plan id.
        id: String,
    },
    /// The plan offers a restore point and neither `--restore-point` nor
    /// `--no-restore-point` was given.
    #[error("the plan offers a restore point; answer with --restore-point or --no-restore-point")]
    RestorePointAnswerNeeded,
    /// A recovery source or destination was refused (UNC, same volume or disk, not an image).
    #[error("the recovery source or destination was refused")]
    RecoveryTarget(RecoveryTargetRefusal),
    /// `scan --fast` needs an NTFS drive root such as `D:\`.
    #[error("the fast scan reads a whole volume; give a drive root such as D:")]
    FastScanNeedsDriveRoot {
        /// The target as resolved.
        path: PathBuf,
    },
    /// No saved recovery plan has this id.
    #[error("no saved recovery plan has the id {id}")]
    RecoveryPlanNotFound {
        /// The id as given.
        id: String,
    },
    /// Reading a volume for recovery needs administrator rights and `--allow-admin` was not
    /// given.
    #[error("reading drive {drive} for recovery needs administrator rights")]
    RecoveryNeedsAdmin {
        /// The drive as the user named it (`E:`), or the volume path when no letter is known.
        drive: String,
    },
    /// A VHD or VHDX file was given where a raw sector image is read.
    #[error("{path:?} is a virtual disk, not a raw sector image")]
    RecoveryImageNotRaw {
        /// The file.
        path: PathBuf,
    },
    /// The configuration file could not be read, parsed or written.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A scan profile name is not valid, or its file is not a valid profile.
    #[error("scan profile {name:?} is not usable: {problem:?}")]
    ScanProfile {
        /// The profile name as given.
        name: String,
        /// What is wrong with it.
        problem: ProfileProblem,
    },
    /// The path of the running `candor.exe` could not be found (the scheduled tasks name it).
    #[error("the program path could not be found")]
    ProgramPath {
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The executable's own folder could not be checked for `portable.marker`.
    #[error("the data folder could not be located")]
    DataLocation {
        /// The marker path whose check failed.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
} // End of enum CliError.

/// Why a scan profile cannot be used; each cause has its own message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileProblem {
    /// The name is not 1 to 64 letters, digits, hyphens or underscores.
    BadName,
    /// The file is larger than the profile limit.
    TooLarge,
    /// The file is not valid profile TOML (an unknown key included).
    NotValid,
    /// The file's `schema_version` is not the supported one.
    WrongVersion,
    /// The target is not an absolute path.
    RelativeTarget,
} // End of enum ProfileProblem.

impl ProfileProblem {
    /// The message id of this cause.
    #[must_use]
    pub fn message_id(self) -> &'static str {
        match self {
            Self::BadName => "cli-error-scan-profile-name",
            Self::TooLarge => "cli-error-scan-profile-too-large",
            Self::NotValid => "cli-error-scan-profile-invalid",
            Self::WrongVersion => "cli-error-scan-profile-version",
            Self::RelativeTarget => "cli-error-scan-profile-target",
        } // End of match self.
    } // End of fn message_id.
} // End of impl ProfileProblem.

impl CliError {
    /// A [`CliError::ReadFile`] for `path`.
    #[must_use]
    pub fn read_file(path: &Path, source: std::io::Error) -> Self {
        Self::ReadFile {
            path: path.to_path_buf(),
            source,
        }
    } // End of fn read_file.

    /// A [`CliError::WriteFile`] for `path`.
    #[must_use]
    pub fn write_file(path: &Path, source: std::io::Error) -> Self {
        Self::WriteFile {
            path: path.to_path_buf(),
            source,
        }
    } // End of fn write_file.
} // End of impl CliError.

/// Converts the core's error families through [`CoreError`], so `?` works on each of them.
macro_rules! through_core {
    ($($source:ty),+ $(,)?) => {
        $(
            impl From<$source> for CliError {
                fn from(error: $source) -> Self {
                    Self::Core(CoreError::from(error))
                } // End of fn from.
            } // End of impl From for CliError.
        )+
    };
} // End of macro through_core.

through_core!(
    PlanError,
    QuarantineError,
    ExecuteError,
    AuditError,
    HistoryError,
    ReportError,
    RuleSetError,
    CareError,
    RecoveryError,
    ScheduleError,
    PrivacyError,
);

impl ToMessage for CliError {
    fn to_message(&self) -> Message {
        match self {
            Self::Core(error) => error.to_message(),
            Self::Os(error) => error.to_message(),
            Self::Logging(error) => error.to_message(),
            Self::I18n(_) => Message::new("cli-error-text"),
            Self::Output(source) => io_message("cli-error-output", None, source),
            Self::Json(_) => Message::new("cli-error-json"),
            Self::Target { path, source } => io_message("cli-error-target", Some(path), source),
            Self::ReadFile { path, source } => {
                io_message("cli-error-read-file", Some(path), source)
            }
            Self::WriteFile { path, source } => {
                io_message("cli-error-write-file", Some(path), source)
            }
            Self::NoDataDir => Message::new("cli-error-no-data-dir"),
            Self::PlanNotFound { id } => {
                Message::new("cli-error-plan-not-found").with_arg("id", id.clone())
            }
            Self::PlanUnreadable { path } => {
                Message::new("cli-error-plan-unreadable").with_arg("path", path_text(path))
            }
            Self::SessionNotFound { id } => {
                Message::new("cli-error-session-not-found").with_arg("id", id.clone())
            }
            Self::HistoryNotFound { id } => {
                Message::new("cli-error-history-not-found").with_arg("id", *id)
            }
            Self::NoReport { id } => Message::new("cli-error-no-report").with_arg("id", *id),
            Self::NothingSelected => Message::new("cli-error-nothing-selected"),
            Self::UnknownRule { id } => {
                Message::new("cli-error-unknown-rule").with_arg("id", id.clone())
            }
            Self::NeedsAdmin { items } => {
                Message::new("cli-error-needs-admin").with_arg("items", items.clone())
            }
            Self::Software(error) => error.to_message(),
            Self::Disk(error) => error.to_message(),
            Self::PlanKindMismatch { id } => {
                Message::new("cli-error-plan-kind-mismatch").with_arg("id", id.clone())
            }
            Self::RestorePointAnswerNeeded => Message::new("cli-error-restore-point-answer"),
            Self::RecoveryTarget(refusal) => refusal.to_message(),
            Self::FastScanNeedsDriveRoot { path } => {
                Message::new("cli-error-fast-scan-root").with_arg("path", path_text(path))
            }
            Self::RecoveryPlanNotFound { id } => {
                Message::new("cli-error-recovery-plan-not-found").with_arg("id", id.clone())
            }
            Self::RecoveryNeedsAdmin { drive } => {
                Message::new("cli-error-recovery-needs-admin").with_arg("drive", drive.clone())
            }
            Self::RecoveryImageNotRaw { path } => {
                Message::new("cli-error-recovery-image-not-raw").with_arg("path", path_text(path))
            }
            Self::Config(error) => error.to_message(),
            Self::ScanProfile { name, problem } => {
                Message::new(problem.message_id()).with_arg("name", name.clone())
            }
            Self::ProgramPath { source } => io_message("cli-error-program-path", None, source),
            Self::DataLocation { path, source } => {
                io_message("cli-error-data-location", Some(path), source)
            }
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for CliError.

/// A message for an I/O failure: the path (when any) and the OS error number, never the
/// English error text.
fn io_message(id: &'static str, path: Option<&Path>, source: &std::io::Error) -> Message {
    let code: i64 = source.raw_os_error().map_or(-1, i64::from);
    let path_value: String = path.map(path_text).unwrap_or_default();

    Message::new(id)
        .with_arg("path", path_value)
        .with_arg("code", code)
} // End of fn io_message.

/// A path as display text (lossy only for display; the path itself is never rebuilt from it).
fn path_text(path: &Path) -> String {
    path.display().to_string()
} // End of fn path_text.
