//! The diagnostic log (part J): tracing events written as one JSON object per line to daily
//! rolling files through a non-blocking writer.
//!
//! - [`file_subscriber`] builds the subscriber and its [`LoggingGuard`] without installing it
//!   (tests use `tracing::subscriber::with_default`); [`init_file_logging`] installs it as the
//!   process default.
//! - Files are `candor.<date>.log` in the given folder (`%LOCALAPPDATA%\Candor\logs` in the
//!   front ends); the oldest beyond `retention_files` are removed by the appender.
//! - [`log_decision`] writes the fields of PLAN.md part J (time, level, event, session, rule id,
//!   risk, path, FileKey, decision and reason, bytes, OS code, error chain). Paths are logged;
//!   file contents never are: no function here reads a file, and [`DecisionEvent`] has no field
//!   that could carry content.

use std::path::{Path, PathBuf};

use candor_os::{Message, ToMessage};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::LevelFilter;

/// The number of daily files kept by default (14 days).
pub const DEFAULT_RETENTION_FILES: usize = 14;

/// The file name prefix of every log file.
pub const LOG_FILE_PREFIX: &str = "candor";

/// The file name suffix (extension) of every log file.
pub const LOG_FILE_SUFFIX: &str = "log";

/// The `event` field value of [`log_decision`] records.
pub const DECISION_EVENT: &str = "decision";

/// Keeps the background writer alive; dropping it flushes every buffered line.
#[derive(Debug)]
#[must_use = "dropping the guard stops the log writer"]
pub struct LoggingGuard {
    /// The non-blocking writer's worker; flushes on drop.
    _worker: WorkerGuard,
} // End of struct LoggingGuard.

/// Why file logging could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoggingError {
    /// The log folder could not be created.
    #[error("cannot create log folder {path:?}: {detail}")]
    CreateDir {
        /// The folder.
        path: PathBuf,
        /// The I/O error's description.
        detail: String,
    },
    /// The rolling file appender could not start in the folder.
    #[error("cannot start the log file in {path:?}: {detail}")]
    Appender {
        /// The folder.
        path: PathBuf,
        /// The appender's description.
        detail: String,
    },
    /// A process-wide subscriber is already installed.
    #[error("logging is already initialized")]
    AlreadyInitialized,
} // End of enum LoggingError.

impl ToMessage for LoggingError {
    fn to_message(&self) -> Message {
        match self {
            Self::CreateDir { path, .. } => {
                let path_text: String = path.display().to_string();

                Message::new("records-logging-error-create-dir").with_arg("path", path_text)
            }
            Self::Appender { path, .. } => {
                let path_text: String = path.display().to_string();

                Message::new("records-logging-error-appender").with_arg("path", path_text)
            }
            Self::AlreadyInitialized => Message::new("records-logging-error-already-initialized"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for LoggingError.

/// One decision about one item, as logged.
#[derive(Debug, Clone, Copy)]
pub struct DecisionEvent<'a> {
    /// The session (plan or run) id.
    pub session: &'a str,
    /// The rule id behind the item.
    pub rule_id: &'a str,
    /// The rule's risk level (`safe`, `review`, `advanced`).
    pub risk: &'a str,
    /// The item's path.
    pub path: &'a Path,
    /// The FileKey display text (`volume:fileid`), when known.
    pub file_key: Option<&'a str>,
    /// What was decided (for example `quarantined`, `skipped`).
    pub decision: &'a str,
    /// Why (a reason code or message id, never file content).
    pub reason: &'a str,
    /// Bytes involved, when known.
    pub bytes: Option<u64>,
    /// The OS error code, when an OS call failed.
    pub os_code: Option<i64>,
    /// The error chain text, when something failed.
    pub error_chain: Option<&'a str>,
} // End of struct DecisionEvent.

/// Builds the JSON file subscriber for `dir` without installing it.
///
/// `retention_files` daily files are kept, today's included (at least 1); older ones are
/// deleted by the appender when it starts and when it rolls over. The folder is created when
/// missing.
///
/// # Errors
///
/// [`LoggingError::CreateDir`] and [`LoggingError::Appender`].
pub fn file_subscriber(
    dir: &Path,
    retention_files: usize,
) -> Result<
    (
        impl tracing::Subscriber + Send + Sync + 'static,
        LoggingGuard,
    ),
    LoggingError,
> {
    std::fs::create_dir_all(dir).map_err(|error| LoggingError::CreateDir {
        path: dir.to_path_buf(),
        detail: error.to_string(),
    })?;

    let appender: RollingFileAppender = rolling_appender(dir, retention_files)?;
    let (writer, worker) = tracing_appender::non_blocking(appender);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_ansi(false)
        .with_max_level(LevelFilter::INFO)
        .with_writer(writer)
        .finish();
    let guard: LoggingGuard = LoggingGuard { _worker: worker };

    Ok((subscriber, guard))
} // End of fn file_subscriber.

/// Installs [`file_subscriber`] as the process-wide default.
///
/// # Errors
///
/// The errors of [`file_subscriber`], and [`LoggingError::AlreadyInitialized`] when another
/// subscriber is already installed.
pub fn init_file_logging(dir: &Path, retention_files: usize) -> Result<LoggingGuard, LoggingError> {
    let is_already_set = tracing::dispatcher::has_been_set();

    if is_already_set {
        // Checked first so a refused call never opens (or prunes) log files.
        return Err(LoggingError::AlreadyInitialized);
    } // End of if is_already_set.

    let (subscriber, guard) = file_subscriber(dir, retention_files)?;

    tracing::subscriber::set_global_default(subscriber)
        .map_err(|_| LoggingError::AlreadyInitialized)?;

    Ok(guard)
} // End of fn init_file_logging.

/// Writes one decision record at INFO level.
pub fn log_decision(event: &DecisionEvent<'_>) {
    let path_text: String = event.path.display().to_string();

    tracing::info!(
        event = DECISION_EVENT,
        session = event.session,
        rule_id = event.rule_id,
        risk = event.risk,
        path = path_text.as_str(),
        file_key = event.file_key,
        decision = event.decision,
        reason = event.reason,
        bytes = event.bytes,
        os_code = event.os_code,
        error_chain = event.error_chain,
    );
} // End of fn log_decision.

/// The daily rolling appender for `dir`.
fn rolling_appender(
    dir: &Path,
    retention_files: usize,
) -> Result<RollingFileAppender, LoggingError> {
    let kept_files: usize = retention_files.max(1);

    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(LOG_FILE_PREFIX)
        .filename_suffix(LOG_FILE_SUFFIX)
        .max_log_files(kept_files)
        .build(dir)
        .map_err(|error| LoggingError::Appender {
            path: dir.to_path_buf(),
            detail: error.to_string(),
        })
} // End of fn rolling_appender.
