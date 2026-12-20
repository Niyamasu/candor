//! [`StartupReport`]: the JSON view of a startup inventory (and, when read through the
//! elevated helper, the boot-time history and comparison), with display text only: exact
//! UTF-16 values stay in the inventory and the care plan.

use candor_os::{Limitation, Message, StartupScope};
use candor_rules::RiskLevel;
use serde::Serialize;

use super::boot::{BootComparison, BootHistory};
use super::model::{
    ItemControl, ItemState, Publisher, StartupInventory, StartupItem, StartupItemId,
    StartupItemKind,
};

/// The startup report format version.
pub const STARTUP_REPORT_SCHEMA_VERSION: u32 = 1;

/// One item as reported.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportItem {
    /// The stable id.
    pub id: StartupItemId,
    /// The kind.
    pub kind: StartupItemKind,
    /// Current user or every user.
    pub scope: StartupScope,
    /// The display name.
    pub name: String,
    /// The command as stored, for display.
    pub command: Option<String>,
    /// The program with environment variables expanded, for display.
    pub target: Option<String>,
    /// Who signed the program.
    pub publisher: Publisher,
    /// The state as read.
    pub state: ItemState,
    /// Review or Advanced.
    pub risk: RiskLevel,
    /// True when Candor never changes it.
    pub report_only: bool,
    /// Why it is reported only.
    pub report_only_reason: Option<Message>,
    /// Where the user can change it instead.
    pub how_to_change: Option<Message>,
    /// Remarks.
    pub notes: Vec<Message>,
} // End of struct ReportItem.

impl ReportItem {
    /// The report view of `item`.
    #[must_use]
    pub fn from_item(item: &StartupItem) -> Self {
        let (report_only_reason, how_to_change) = match &item.control {
            ItemControl::ReportOnly { why, how } => (Some(why.clone()), how.clone()),
            ItemControl::StartupApproved { .. }
            | ItemControl::Service { .. }
            | ItemControl::Task { .. } => (None, None),
        }; // End of match item.control.

        Self {
            id: item.id.clone(),
            kind: item.kind,
            scope: item.scope,
            name: item.display_name.clone(),
            command: item
                .command
                .as_ref()
                .map(|command| command.to_string_lossy()),
            target: item.target.as_ref().map(|target| target.display.clone()),
            publisher: item.publisher.clone(),
            state: item.state.clone(),
            risk: item.risk,
            report_only: item.is_report_only(),
            report_only_reason,
            how_to_change,
            notes: item.notes.clone(),
        }
    } // End of fn from_item.
} // End of impl ReportItem.

/// The startup report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StartupReport {
    /// Always [`STARTUP_REPORT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Every item.
    pub items: Vec<ReportItem>,
    /// What could not be read.
    pub limitations: Vec<Limitation>,
    /// Boot-time history, when it was read (needs the elevated helper).
    pub boot_history: Option<BootHistory>,
    /// The before/after comparison, when one was made.
    pub boot_comparison: Option<BootComparison>,
} // End of struct StartupReport.

impl StartupReport {
    /// The report of `inventory`, without boot data.
    #[must_use]
    pub fn new(inventory: &StartupInventory) -> Self {
        Self {
            schema_version: STARTUP_REPORT_SCHEMA_VERSION,
            items: inventory.items.iter().map(ReportItem::from_item).collect(),
            limitations: inventory.limitations.clone(),
            boot_history: None,
            boot_comparison: None,
        }
    } // End of fn new.

    /// Adds the boot-time history.
    #[must_use]
    pub fn with_boot_history(mut self, history: BootHistory) -> Self {
        self.boot_history = Some(history);
        self
    } // End of fn with_boot_history.

    /// Adds a before/after comparison.
    #[must_use]
    pub fn with_boot_comparison(mut self, comparison: BootComparison) -> Self {
        self.boot_comparison = Some(comparison);
        self
    } // End of fn with_boot_comparison.
} // End of impl StartupReport.
