//! The state Tauri manages for every command: text, data folder, the OS services and the
//! sessions of the open scan and of pending actions.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_core::config::CONFIG_FILE;
use candor_core::data_location::DataLocation;
use candor_core::storage::paging::TreePager;
use candor_core::storage::tree::ScanTree;
use candor_os::{TaskStore, VolumeSource};
use candor_rules::RuleSet;

use crate::commands::session::ActionSession;
use crate::text::GuiText;

/// The open scan: its tree and the pager over it.
#[derive(Debug, Default)]
pub struct ScanSession {
    /// The last finished scan, if any.
    pub tree: Option<ScanTree>,
    /// The cached child orders of `tree` (cleared whenever `tree` changes).
    pub pager: TreePager,
} // End of struct ScanSession.

/// What the Schedule page needs: Task Scheduler, the program every task starts and the rules
/// scheduled cleaning is checked against.
pub struct ScheduleServices {
    /// The task store (the Windows Task Scheduler, or a fake in tests).
    pub tasks: Box<dyn TaskStore>,
    /// The absolute path of `candor.exe`, the program of every scheduled task.
    pub cli_program: PathBuf,
    /// The rule set the Safe-only check of scheduled cleaning uses.
    pub rules: RuleSet,
} // End of struct ScheduleServices.

impl std::fmt::Debug for ScheduleServices {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScheduleServices")
            .field("cli_program", &self.cli_program)
            .field("rules", &self.rules.id())
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for ScheduleServices.

/// Everything the commands share.
pub struct GuiState {
    /// The Fluent text.
    pub text: GuiText,
    /// The data folder (portable or installed).
    pub data: DataLocation,
    /// The volume walker used by `scan_start`.
    pub volume: Box<dyn VolumeSource>,
    /// The open scan.
    pub scan: Mutex<ScanSession>,
    /// Pending plans and the services of the action pages.
    pub actions: Mutex<ActionSession>,
    /// The scheduling services; `None` until [`GuiState::with_schedule`] adds them, and then
    /// `schedule_set` answers `gui-error-unavailable`. The lock also serializes saves.
    pub schedule: Option<Mutex<ScheduleServices>>,
} // End of struct GuiState.

impl std::fmt::Debug for GuiState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuiState")
            .field("data", &self.data)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for GuiState.

impl GuiState {
    /// Builds the state from its parts (the composition root passes the Windows services,
    /// tests pass fakes); scheduling is added with [`GuiState::with_schedule`].
    #[must_use]
    pub fn new(
        text: GuiText,
        data: DataLocation,
        volume: Box<dyn VolumeSource>,
        actions: ActionSession,
    ) -> Self {
        Self {
            text,
            data,
            volume,
            scan: Mutex::new(ScanSession::default()),
            actions: Mutex::new(actions),
            schedule: None,
        }
    } // End of fn new.

    /// The state with the scheduling services.
    #[must_use]
    pub fn with_schedule(mut self, services: ScheduleServices) -> Self {
        self.schedule = Some(Mutex::new(services));
        self
    } // End of fn with_schedule.

    /// The settings file in the data folder (`config.toml`).
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.data.dir().join(CONFIG_FILE)
    } // End of fn config_path.
} // End of impl GuiState.

/// Locks `mutex`; a poisoned lock is taken over, because every session value stays valid
/// after a panicked command (each command replaces whole values, never half-updates them).
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
} // End of fn lock.
