//! Risk assignment for startup items (PLAN.md D.4): user-scope entries are Review;
//! machine-scope entries, services and tasks under `\Microsoft\` are Advanced; other tasks and
//! browser extensions are Review. No startup item is ever Safe, so none is pre-selected.

use candor_os::{StartupScope, TaskPath};
use candor_rules::RiskLevel;
use serde::{Deserialize, Serialize};

/// What a risk is assigned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskSubject {
    /// A current-user Run, RunOnce or Startup-folder entry (third-party or not).
    UserEntry,
    /// An every-user (HKLM, all-users folder) Run, RunOnce or Startup-folder entry.
    MachineEntry,
    /// A Windows service.
    Service,
    /// A scheduled task under `\Microsoft\`.
    MicrosoftTask,
    /// Any other scheduled task.
    OtherTask,
    /// A browser extension.
    BrowserExtension,
} // End of enum RiskSubject.

impl RiskSubject {
    /// The subject for a Run, RunOnce or Startup-folder entry of `scope`.
    #[must_use]
    pub fn of_entry(scope: StartupScope) -> Self {
        match scope {
            StartupScope::User => Self::UserEntry,
            StartupScope::Machine => Self::MachineEntry,
        } // End of match scope.
    } // End of fn of_entry.

    /// The subject for the task at `path`.
    #[must_use]
    pub fn of_task(path: &TaskPath) -> Self {
        let is_microsoft = path.is_microsoft();

        if is_microsoft {
            Self::MicrosoftTask
        } else {
            Self::OtherTask
        } // End of if is_microsoft.
    } // End of fn of_task.

    /// The risk level of the subject (the D.4 table).
    #[must_use]
    pub fn risk(self) -> RiskLevel {
        match self {
            Self::UserEntry | Self::OtherTask | Self::BrowserExtension => RiskLevel::Review,
            Self::MachineEntry | Self::Service | Self::MicrosoftTask => RiskLevel::Advanced,
        } // End of match self.
    } // End of fn risk.
} // End of impl RiskSubject.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::WideText;

    fn task(path: &str) -> TaskPath {
        TaskPath(WideText::from_str_units(path))
    } // End of fn task.

    #[test]
    fn risk_table_matches_d4() {
        let table: [(RiskSubject, RiskLevel); 6] = [
            (RiskSubject::UserEntry, RiskLevel::Review),
            (RiskSubject::MachineEntry, RiskLevel::Advanced),
            (RiskSubject::Service, RiskLevel::Advanced),
            (RiskSubject::MicrosoftTask, RiskLevel::Advanced),
            (RiskSubject::OtherTask, RiskLevel::Review),
            (RiskSubject::BrowserExtension, RiskLevel::Review),
        ];

        for (subject, expected) in table {
            assert_eq!(subject.risk(), expected, "{subject:?}");
        } // End of for subject.
    } // End of fn risk_table_matches_d4.

    #[test]
    fn no_subject_is_safe() {
        let subjects: [RiskSubject; 6] = [
            RiskSubject::UserEntry,
            RiskSubject::MachineEntry,
            RiskSubject::Service,
            RiskSubject::MicrosoftTask,
            RiskSubject::OtherTask,
            RiskSubject::BrowserExtension,
        ];

        assert!(
            subjects
                .iter()
                .all(|subject| subject.risk() != RiskLevel::Safe)
        );
    } // End of fn no_subject_is_safe.

    #[test]
    fn scopes_and_task_folders_map_to_subjects() {
        assert_eq!(
            RiskSubject::of_entry(StartupScope::User),
            RiskSubject::UserEntry
        );
        assert_eq!(
            RiskSubject::of_entry(StartupScope::Machine),
            RiskSubject::MachineEntry
        );
        assert_eq!(
            RiskSubject::of_task(&task(r"\Microsoft\Windows\Defrag\ScheduledDefrag")),
            RiskSubject::MicrosoftTask
        );
        assert_eq!(
            RiskSubject::of_task(&task(r"\GoogleUpdateTaskMachineUA")),
            RiskSubject::OtherTask
        );
    } // End of fn scopes_and_task_folders_map_to_subjects.
} // End of mod tests.
