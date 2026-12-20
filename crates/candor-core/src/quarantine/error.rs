//! Errors of quarantine, restore, purge and journal recovery.

use std::path::PathBuf;

use candor_os::{Message, OsError, ToMessage};

use super::entry::SessionId;
use crate::cleaning::ItemId;

/// A failure in the quarantine store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QuarantineError {
    /// An OS file operation failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// Reading or writing the journal failed.
    #[error("quarantine journal {path:?}: {source}")]
    Journal {
        /// The journal file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A journal record could not be encoded as JSON.
    #[error("quarantine journal {path:?}: cannot encode a record: {source}")]
    Encode {
        /// The journal file.
        path: PathBuf,
        /// The encoder error.
        source: serde_json::Error,
    },
    /// The journal holds a record that cannot be parsed or is out of order.
    #[error("quarantine journal {path:?} is corrupt at line {line}")]
    CorruptJournal {
        /// The journal file.
        path: PathBuf,
        /// The 1-based line.
        line: u64,
    },
    /// Restore found the original path taken; "restore as copy" is offered instead.
    #[error("original path {0:?} is taken")]
    OriginalTaken(PathBuf),
    /// The target chosen for "restore as copy" already exists.
    #[error("copy target {0:?} already exists")]
    TargetTaken(PathBuf),
    /// The item and its store are on different volumes (a move would copy).
    #[error("{0:?} is not on the store's volume")]
    CrossVolume(PathBuf),
    /// The item lies inside the quarantine store itself.
    #[error("{0:?} is inside the quarantine store")]
    InsideStore(PathBuf),
    /// The path is relative or contains `..`, so it cannot be placed safely.
    #[error("{0:?} is not a plain absolute path")]
    UnsupportedPath(PathBuf),
    /// The file has hard links that are not all in the plan; it is reported, not moved.
    #[error("{0:?} has hard links outside the plan")]
    ExtraHardLinks(PathBuf),
    /// The item is a cloud placeholder; it is never opened, so nothing is downloaded.
    #[error("{0:?} is a cloud-only file")]
    CloudOnly(PathBuf),
    /// The item's identity changed between the executor's check and the move.
    #[error("{0:?} changed right before it was moved")]
    Changed(PathBuf),
    /// After restore the content hash differs from the manifest.
    #[error("restored {0:?} differs from the manifest")]
    VerifyFailed(PathBuf),
    /// "Restore as copy" of a folder (the file operations copy single files only).
    #[error("{0:?} is a folder; only files can be restored as a copy")]
    FolderCopyUnsupported(PathBuf),
    /// The session does not exist.
    #[error("unknown quarantine session {0:?}")]
    UnknownSession(SessionId),
    /// The item is not in the session's plan.
    #[error("item {item:?} is not in quarantine session {session:?}")]
    NotInSession {
        /// The session.
        session: SessionId,
        /// The item.
        item: ItemId,
    },
    /// The item is not in the store right now (never moved, restored, purged or pending).
    #[error("item {item:?} of session {session:?} is not in the quarantine store")]
    NotQuarantined {
        /// The session.
        session: SessionId,
        /// The item.
        item: ItemId,
    },
    /// A route call came before `begin` or after `commit`.
    #[error("no quarantine session is open")]
    NoOpenSession,
    /// A step failed half-way and could not be undone; the session must be resumed or rolled
    /// back before anything else happens in it.
    #[error("quarantine session {0:?} needs recovery")]
    NeedsRecovery(SessionId),
    /// The purge plan presented differs from the one recomputed now.
    #[error("the purge plan changed since it was shown")]
    PurgePlanChanged,
    /// The caller cancelled.
    #[error("quarantine cancelled")]
    Cancelled,
} // End of enum QuarantineError.

impl QuarantineError {
    /// Wraps a journal I/O error with its file.
    pub(crate) fn journal(path: &std::path::Path, source: std::io::Error) -> Self {
        Self::Journal {
            path: path.to_path_buf(),
            source,
        }
    } // End of fn journal.
} // End of impl QuarantineError.

/// The display text of a path argument (lossy only for display; the path itself is kept).
fn path_arg(path: &std::path::Path) -> String {
    path.display().to_string()
} // End of fn path_arg.

impl ToMessage for QuarantineError {
    fn to_message(&self) -> Message {
        match self {
            Self::Os(error) => error.to_message(),
            Self::Journal { path, .. } | Self::Encode { path, .. } => {
                Message::new("quarantine-error-journal").with_arg("path", path_arg(path))
            }
            Self::CorruptJournal { path, line } => Message::new("quarantine-error-corrupt-journal")
                .with_arg("path", path_arg(path))
                .with_arg("line", *line),
            Self::OriginalTaken(path) => {
                Message::new("quarantine-error-original-taken").with_arg("path", path_arg(path))
            }
            Self::TargetTaken(path) => {
                Message::new("quarantine-error-target-taken").with_arg("path", path_arg(path))
            }
            Self::CrossVolume(path) => {
                Message::new("quarantine-error-cross-volume").with_arg("path", path_arg(path))
            }
            Self::InsideStore(path) => {
                Message::new("quarantine-error-inside-store").with_arg("path", path_arg(path))
            }
            Self::UnsupportedPath(path) => {
                Message::new("quarantine-error-unsupported-path").with_arg("path", path_arg(path))
            }
            Self::ExtraHardLinks(path) => {
                Message::new("quarantine-error-extra-hard-links").with_arg("path", path_arg(path))
            }
            Self::CloudOnly(path) => {
                Message::new("quarantine-error-cloud-only").with_arg("path", path_arg(path))
            }
            Self::Changed(path) => {
                Message::new("quarantine-error-changed").with_arg("path", path_arg(path))
            }
            Self::VerifyFailed(path) => {
                Message::new("quarantine-error-verify-failed").with_arg("path", path_arg(path))
            }
            Self::FolderCopyUnsupported(path) => {
                Message::new("quarantine-error-folder-copy").with_arg("path", path_arg(path))
            }
            Self::UnknownSession(session) => Message::new("quarantine-error-unknown-session")
                .with_arg("session", session.0.clone()),
            Self::NotInSession { session, item } => Message::new("quarantine-error-not-in-session")
                .with_arg("session", session.0.clone())
                .with_arg("item", u64::from(item.0)),
            Self::NotQuarantined { session, item } => {
                Message::new("quarantine-error-not-quarantined")
                    .with_arg("session", session.0.clone())
                    .with_arg("item", u64::from(item.0))
            }
            Self::NoOpenSession => Message::new("quarantine-error-no-open-session"),
            Self::NeedsRecovery(session) => Message::new("quarantine-error-needs-recovery")
                .with_arg("session", session.0.clone()),
            Self::PurgePlanChanged => Message::new("quarantine-error-purge-plan-changed"),
            Self::Cancelled => Message::new("quarantine-error-cancelled"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for QuarantineError.
