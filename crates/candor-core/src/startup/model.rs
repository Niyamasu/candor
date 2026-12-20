//! The startup inventory model: [`StartupItem`] (one Run, RunOnce, Startup-folder, task,
//! service or browser-extension entry with its publisher, state, risk and how it may be
//! changed) and [`StartupInventory`] (every item plus what could not be read).

use std::path::PathBuf;

use candor_os::{
    ApprovedSlot, FileTime, Limitation, Message, ServiceRunState, ServiceStartConfig,
    SignatureInfo, SignatureStatus, StartupScope, TaskPath, TaskState, WideText,
};
use candor_rules::RiskLevel;
use serde::{Deserialize, Serialize};

use super::ids;

/// A startup item's stable id: its source plus its name (for example `run:user:native:OneDrive`
/// or `service:Spooler`). The same entry gets the same id on every run, so a selection made
/// from one inventory finds the item again in the next.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StartupItemId(pub String);

/// What kind of startup item this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartupItemKind {
    /// A `...\CurrentVersion\Run` value.
    Run,
    /// A `...\CurrentVersion\RunOnce` value (reported only).
    RunOnce,
    /// A file or shortcut in a Startup folder.
    StartupFolder,
    /// A scheduled task.
    Task,
    /// A Windows service.
    Service,
    /// A browser extension (reported only; changed in the browser).
    BrowserExtension,
} // End of enum StartupItemKind.

impl StartupItemKind {
    /// The kind's display name (a Fluent message).
    #[must_use]
    pub fn label(self) -> Message {
        let id: &'static str = match self {
            Self::Run => ids::KIND_RUN,
            Self::RunOnce => ids::KIND_RUN_ONCE,
            Self::StartupFolder => ids::KIND_STARTUP_FOLDER,
            Self::Task => ids::KIND_TASK,
            Self::Service => ids::KIND_SERVICE,
            Self::BrowserExtension => ids::KIND_BROWSER_EXTENSION,
        }; // End of match self.

        Message::new(id)
    } // End of fn label.
} // End of impl StartupItemKind.

/// Who signed an item's program. Candor reports signatures only; it never calls a program
/// malicious, and revocation is never checked (no network access).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "publisher", rename_all = "kebab-case")]
pub enum Publisher {
    /// Signed, and the chain is trusted (revocation not checked).
    Signed {
        /// The signer's display name, when Windows gave one.
        signer: Option<String>,
        /// True when the signature came from a catalog, not the file.
        catalog_signed: bool,
    },
    /// No signature.
    NotSigned,
    /// Signed, but Windows did not trust the signature.
    NotTrusted {
        /// The `WinVerifyTrust` result.
        code: i32,
    },
    /// The signature was not checked.
    NotChecked {
        /// Why (a Fluent message).
        reason: Message,
    },
    /// The item has no program of its own (browser extensions).
    NotApplicable,
} // End of enum Publisher.

impl Publisher {
    /// The publisher as Windows reported the signature.
    #[must_use]
    pub fn from_signature(info: &SignatureInfo) -> Self {
        match info.status {
            SignatureStatus::Trusted => Self::Signed {
                signer: info.signer.clone(),
                catalog_signed: info.catalog_signed,
            },
            SignatureStatus::Untrusted { code } => Self::NotTrusted { code },
            SignatureStatus::Unsigned => Self::NotSigned,
        } // End of match info.status.
    } // End of fn from_signature.

    /// The publisher for display (a Fluent message; "not signed", never "malicious").
    #[must_use]
    pub fn label(&self) -> Message {
        match self {
            Self::Signed {
                signer: Some(signer),
                ..
            } => Message::new(ids::PUBLISHER_SIGNED).with_arg("signer", signer.as_str()),
            Self::Signed { signer: None, .. } => Message::new(ids::PUBLISHER_SIGNED_UNNAMED),
            Self::NotSigned => Message::new(ids::PUBLISHER_NOT_SIGNED),
            Self::NotTrusted { code } => {
                Message::new(ids::PUBLISHER_NOT_TRUSTED).with_arg("code", i64::from(*code))
            }
            Self::NotChecked { .. } => Message::new(ids::PUBLISHER_NOT_CHECKED),
            Self::NotApplicable => Message::new(ids::PUBLISHER_NOT_APPLICABLE),
        } // End of match self.
    } // End of fn label.
} // End of impl Publisher.

/// The decoded `StartupApproved` value of a Run or Startup-folder entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ApprovalState {
    /// Enabled (first DWORD 0x02 or 0x06).
    Enabled,
    /// Disabled (first DWORD 0x03).
    Disabled {
        /// When it was disabled; `None` when the time stamp is zero.
        disabled_at: Option<FileTime>,
    },
    /// No approval value: Windows runs the entry.
    NotSet,
    /// Any other value: reported only, never changed.
    Unknown,
} // End of enum ApprovalState.

/// An item's current state as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ItemState {
    /// A Run or Startup-folder entry with its approval state.
    Approval {
        /// The decoded value.
        approval: ApprovalState,
    },
    /// A RunOnce entry (no approval value exists for it).
    NoApprovalValue,
    /// A service.
    Service {
        /// The start type and delayed flag.
        start: ServiceStartConfig,
        /// Running or not.
        running: ServiceRunState,
    },
    /// A scheduled task.
    Task {
        /// Enabled or disabled.
        task_state: TaskState,
        /// True when the task is marked hidden.
        hidden: bool,
    },
    /// A browser extension.
    Extension {
        /// The browser's enabled flag, when the profile file had one.
        enabled: Option<bool>,
    },
} // End of enum ItemState.

/// How an item may be changed: through a care plan with its exact current value, or not at
/// all (reported only, with why and where the user can change it).
#[derive(Debug, Clone, PartialEq)]
pub enum ItemControl {
    /// A current-user `StartupApproved` value.
    StartupApproved {
        /// Where the value lives.
        slot: ApprovedSlot,
        /// Its raw bytes as read (`None` = absent).
        current: Option<Vec<u8>>,
    },
    /// A service's start configuration (elevated).
    Service {
        /// The service name.
        name: WideText,
        /// The configuration as read.
        current: ServiceStartConfig,
    },
    /// A scheduled task's enabled state.
    Task {
        /// The task path.
        path: TaskPath,
        /// The state as read.
        current: TaskState,
    },
    /// Never changed by Candor.
    ReportOnly {
        /// Why (a Fluent message).
        why: Message,
        /// Where the user can change it, when there is such a place.
        how: Option<Message>,
    },
} // End of enum ItemControl.

/// What an item starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandTarget {
    /// The program exactly as stored (unexpanded), as a path.
    pub program: PathBuf,
    /// The arguments, verbatim.
    pub arguments: WideText,
    /// The program with environment variables expanded, for display only (never written).
    pub display: String,
    /// The program with environment variables expanded, exact; used only to read its
    /// signature (never written).
    pub expanded: PathBuf,
} // End of struct CommandTarget.

/// One startup item.
#[derive(Debug, Clone, PartialEq)]
pub struct StartupItem {
    /// The stable id.
    pub id: StartupItemId,
    /// The kind.
    pub kind: StartupItemKind,
    /// Current user or every user (services and tasks are machine-wide).
    pub scope: StartupScope,
    /// The exact name (Run value name, file name, service name, task path, extension id).
    pub name: WideText,
    /// The name for display (service display name, extension name).
    pub display_name: String,
    /// The command exactly as stored, when there is one.
    pub command: Option<WideText>,
    /// What it starts, when the command or shortcut could be read.
    pub target: Option<CommandTarget>,
    /// Who signed the program.
    pub publisher: Publisher,
    /// The state as read.
    pub state: ItemState,
    /// Review or Advanced (never Safe).
    pub risk: RiskLevel,
    /// How it may be changed.
    pub control: ItemControl,
    /// Remarks for the user (hidden task, unreadable shortcut, ...), as Fluent messages.
    pub notes: Vec<Message>,
} // End of struct StartupItem.

impl StartupItem {
    /// True when Candor never changes this item.
    #[must_use]
    pub fn is_report_only(&self) -> bool {
        matches!(self.control, ItemControl::ReportOnly { .. })
    } // End of fn is_report_only.
} // End of impl StartupItem.

/// Every startup item that could be read, plus what could not.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StartupInventory {
    /// The items, in listing order (entries, services, tasks, extensions).
    pub items: Vec<StartupItem>,
    /// Sources that could not be read, incomplete lists and admin-only data.
    pub limitations: Vec<Limitation>,
} // End of struct StartupInventory.

impl StartupInventory {
    /// The item with `id`.
    #[must_use]
    pub fn item(&self, id: &StartupItemId) -> Option<&StartupItem> {
        self.items.iter().find(|item| item.id == *id)
    } // End of fn item.
} // End of impl StartupInventory.
