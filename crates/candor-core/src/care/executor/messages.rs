//! The Fluent messages of care runs: the dry run (every change with its previous and new
//! value; nothing is written) and the outcome of every item and of the restore point. Every id
//! is defined in `i18n/en-US/care.ftl`.

use candor_fs_parsers::startup_approved::{ApprovedState, decode};
use candor_os::{Message, OsCommand, ServiceStartConfig, ServiceStartType, TaskState, ToMessage};
use candor_rules::RiskLevel;

use super::{CareOutcome, CareRefusal, CareSummary, RestorePointReport};
use crate::care::plan::care_plan_hash;
use crate::care::plan::{CareAction, CareItem, CarePlan, ElevationNeed, RestorePointOffer};
use crate::elevation::ProtocolError;

/// The dry run of `plan`: a header with the item count and the plan hash to confirm, one line
/// per item with its risk, title and previous and new value, an admin note for items that need
/// the helper, the restore-point offer, and a closing line saying nothing was written.
#[must_use]
pub fn dry_run(plan: &CarePlan) -> Vec<Message> {
    let count: u64 = u64::try_from(plan.items.len()).unwrap_or(u64::MAX);
    let hash_text: String = care_plan_hash(plan)
        .map(|hash| hash.to_string())
        .unwrap_or_default();
    let mut lines: Vec<Message> = Vec::with_capacity(plan.items.len().saturating_mul(2) + 3);

    lines.push(
        Message::new("care-dry-run-header")
            .with_arg("count", count)
            .with_arg("hash", hash_text),
    );

    for item in &plan.items {
        lines.push(item_line(item));

        let needs_admin = item.elevation != ElevationNeed::None;

        if needs_admin {
            lines.push(Message::new("care-dry-run-needs-admin"));
        } // End of if needs_admin.
    } // End of for item.

    lines.extend(offer_line(plan.restore_point));
    lines.push(Message::new("care-dry-run-nothing-written"));
    lines
} // End of fn dry_run.

/// The dry-run line of one item.
fn item_line(item: &CareItem) -> Message {
    let base = |id: &'static str| {
        Message::new(id)
            .with_arg("item", item.id.0)
            .with_arg("risk", risk_selector(item.risk))
            .with_arg("title", item.title.as_str())
    };

    match &item.action {
        CareAction::StartupApproved { previous, new, .. } => base("care-dry-run-startup")
            .with_arg("previous", approved_selector(previous.as_deref()))
            .with_arg("new", approved_selector(new.as_deref())),
        CareAction::ServiceStart { previous, new, .. } => base("care-dry-run-service")
            .with_arg("previous", service_selector(*previous))
            .with_arg("new", service_selector(*new)),
        CareAction::TaskState { previous, new, .. } => base("care-dry-run-task")
            .with_arg("previous", task_selector(*previous))
            .with_arg("new", task_selector(*new)),
        CareAction::Uninstall { .. } => base("care-dry-run-uninstall"),
        CareAction::OsMechanism { command } => {
            base("care-dry-run-mechanism").with_arg("command", command_text(command))
        }
    } // End of match action.
} // End of fn item_line.

/// The restore-point line of the offer, when there is one.
fn offer_line(offer: RestorePointOffer) -> Option<Message> {
    match offer {
        RestorePointOffer::NotNeeded => None,
        RestorePointOffer::Offered => Some(Message::new("care-restore-point-offer")),
        RestorePointOffer::SkippedRecent { .. } => {
            Some(Message::new("care-restore-point-skipped-recent"))
        }
    } // End of match offer.
} // End of fn offer_line.

/// The Fluent selector of a risk level.
fn risk_selector(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "safe",
        RiskLevel::Review => "review",
        RiskLevel::Advanced => "advanced",
    } // End of match risk.
} // End of fn risk_selector.

/// The Fluent selector of a `StartupApproved` value (absent, enabled, disabled or unknown).
fn approved_selector(value: Option<&[u8]>) -> &'static str {
    match value.map(decode) {
        None => "absent",
        Some(ApprovedState::Enabled { .. }) => "enabled",
        Some(ApprovedState::Disabled { .. }) => "disabled",
        Some(ApprovedState::Unknown) => "unknown",
    } // End of match value.
} // End of fn approved_selector.

/// The Fluent selector of a service start configuration.
fn service_selector(config: ServiceStartConfig) -> &'static str {
    match (config.start_type, config.delayed_auto_start) {
        (ServiceStartType::Auto, true) => "auto-delayed",
        (ServiceStartType::Auto, false) => "auto",
        (ServiceStartType::Demand, _) => "demand",
        (ServiceStartType::Disabled, _) => "disabled",
        (ServiceStartType::Boot, _) => "boot",
        (ServiceStartType::System, _) => "system",
    } // End of match config.
} // End of fn service_selector.

/// The Fluent selector of a task state.
fn task_selector(state: TaskState) -> &'static str {
    match state {
        TaskState::Enabled => "enabled",
        TaskState::Disabled => "disabled",
    } // End of match state.
} // End of fn task_selector.

/// The command as people read it: the program's path under `%SystemRoot%` and its arguments
/// (display only; the command itself never goes through text).
fn command_text(command: &OsCommand) -> String {
    let arguments: Vec<String> = command
        .args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();

    format!(
        "{} {}",
        command.program.relative_path(),
        arguments.join(" ")
    )
} // End of fn command_text.

impl ToMessage for CareOutcome {
    fn to_message(&self) -> Message {
        match self {
            Self::Applied => Message::new("care-outcome-applied"),
            Self::Completed { exit_code } => {
                Message::new("care-outcome-completed").with_arg("code", *exit_code)
            }
            Self::Drifted => Message::new("care-outcome-drifted"),
            Self::Failed {
                os_code: Some(code),
            } => Message::new("care-outcome-failed").with_arg("code", i64::from(*code)),
            Self::Failed { os_code: None } => Message::new("care-outcome-failed-no-code"),
            Self::NotVerified {
                os_code: Some(code),
            } => Message::new("care-outcome-not-verified").with_arg("code", i64::from(*code)),
            Self::NotVerified { os_code: None } => {
                Message::new("care-outcome-not-verified-no-code")
            }
            Self::UninstallerFailed { exit_code } => {
                Message::new("care-outcome-uninstaller-failed").with_arg("code", *exit_code)
            }
            Self::ToolFailed { exit_code } => {
                Message::new("care-outcome-tool-failed").with_arg("code", *exit_code)
            }
            Self::Stopped => Message::new("care-outcome-stopped"),
            Self::NeedsAdmin => Message::new("care-outcome-needs-admin"),
            Self::Refused { reason } => reason.to_message(),
            Self::SkippedNoRestorePoint => Message::new("care-outcome-skipped-no-restore-point"),
            Self::NotMeasured => Message::new("care-outcome-not-measured"),
            Self::Cancelled => Message::new("care-outcome-cancelled"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for CareOutcome.

impl ToMessage for CareRefusal {
    fn to_message(&self) -> Message {
        match self {
            Self::MachineScope => Message::new("care-outcome-refused-machine-scope"),
            Self::UnknownApprovedValue => Message::new("care-outcome-refused-unknown-value"),
            Self::NotInCatalogue => Message::new("care-outcome-refused-not-in-catalogue"),
            Self::Helper { reason } => ProtocolError::Refused(*reason).to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for CareRefusal.

impl ToMessage for RestorePointReport {
    fn to_message(&self) -> Message {
        match self {
            Self::NotRequested => Message::new("care-restore-point-not-requested"),
            Self::Created => Message::new("care-restore-point-created"),
            Self::Refused { exit_code } => {
                Message::new("care-restore-point-refused").with_arg("code", i64::from(*exit_code))
            }
            Self::Failed { .. } => Message::new("care-restore-point-failed"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for RestorePointReport.

impl ToMessage for CareSummary {
    fn to_message(&self) -> Message {
        let total: u64 = u64::try_from(self.items.len()).unwrap_or(u64::MAX);
        let done: u64 = self
            .items
            .iter()
            .filter(|result| {
                matches!(
                    result.outcome,
                    CareOutcome::Applied | CareOutcome::Completed { .. }
                )
            })
            .fold(0, |count, _| count.saturating_add(1));

        Message::new("care-summary")
            .with_arg("done", done)
            .with_arg("total", total)
    } // End of fn to_message.
} // End of impl ToMessage for CareSummary.
