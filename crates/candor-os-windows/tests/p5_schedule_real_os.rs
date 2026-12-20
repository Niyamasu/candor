//! Phase 5 real-OS check of scheduled tasks, run only with `CANDOR_REAL_OS_TESTS=1`: a daily
//! and a weekly task are registered in `\CandorTest\P5Schedule-<pid>\` as the current user
//! (interactive token, least privilege, no password, so a standard account suffices), read
//! back, and deleted with their emptied folder. A guard deletes them also when an assertion
//! fails. A task another author registered in an own folder (through `schtasks`) is neither
//! replaced nor deleted. No task outside `\CandorTest\` is touched; nothing here needs
//! administrator rights.
//! The program is this test binary with a filter that matches no test, so a task that fired
//! before the guard ran would do nothing.

#![cfg(windows)]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use candor_os::{
    CancelToken, OsErrorKind, OwnTaskSpec, TaskListing, TaskPath, TaskSchedule, TaskState,
    TaskStore, TaskTriggerKind, TimeOfDay, WeekdaySet, WideText,
};
use candor_os_windows::tasks::WindowsTaskStore;

/// The opt-in variable for tests that change real (test-only) OS state.
const REAL_OS_TESTS_VAR: &str = "CANDOR_REAL_OS_TESTS";

/// The argument string of the test tasks: a test filter that matches nothing.
const NEVER_RUN: &str = "--candor-never-run";

#[cfg(test)]
/// True when the real-OS tests were asked for.
fn real_os_enabled(test: &str) -> bool {
    let is_enabled = std::env::var_os(REAL_OS_TESTS_VAR).is_some_and(|value| value == "1");

    if !is_enabled {
        eprintln!("skipped {test}: {REAL_OS_TESTS_VAR}=1 is not set");
    } // End of if not enabled.

    is_enabled
} // End of fn real_os_enabled.

#[cfg(test)]
/// Deletes own test tasks (and their emptied folders) when dropped.
struct TasksGuard {
    /// The task paths.
    paths: Vec<TaskPath>,
} // End of struct TasksGuard.

#[cfg(test)]
impl Drop for TasksGuard {
    fn drop(&mut self) {
        let store = WindowsTaskStore::new();

        for path in &self.paths {
            if let Err(error) = store.delete_own(path) {
                let is_gone = error.kind() == OsErrorKind::NotFound;

                if !is_gone {
                    eprintln!("could not delete test task {}: {error:?}", path.0);
                } // End of if not gone.
            } // End of if let delete_own.
        } // End of for path.
    } // End of fn drop.
} // End of impl Drop for TasksGuard.

#[cfg(test)]
/// An own test task with `schedule`.
fn spec(path: &TaskPath, schedule: TaskSchedule) -> OwnTaskSpec {
    OwnTaskSpec {
        path: path.clone(),
        program: std::env::current_exe().unwrap(),
        arguments: WideText::from(NEVER_RUN),
        schedule: Some(schedule),
    }
} // End of fn spec.

#[cfg(test)]
/// The listed task at `path`.
fn listed<'a>(listing: &'a TaskListing, path: &TaskPath) -> &'a candor_os::ScheduledTaskInfo {
    listing
        .tasks
        .iter()
        .find(|task| task.path == *path)
        .unwrap()
} // End of fn listed.

#[test]
#[cfg(test)]
fn scheduled_tasks_register_with_triggers_and_delete_with_their_folder() {
    if !real_os_enabled("scheduled_tasks_register_with_triggers_and_delete_with_their_folder") {
        return;
    } // End of if not enabled.

    let store = WindowsTaskStore::new();
    let folder: String = format!(r"\CandorTest\P5Schedule-{}", std::process::id());
    let daily_path = TaskPath(WideText::from_str_units(&format!(r"{folder}\Daily")));
    let weekly_path = TaskPath(WideText::from_str_units(&format!(r"{folder}\Weekly")));
    let daily = TaskSchedule::Daily {
        at: TimeOfDay::new(3, 17).unwrap(),
    };
    let weekly = TaskSchedule::Weekly {
        days: WeekdaySet::from_bits(0b000_0010).unwrap(),
        at: TimeOfDay::new(4, 41).unwrap(),
    };

    // The guard exists before registering, so a half-done registration is cleaned too.
    let guard = TasksGuard {
        paths: vec![daily_path.clone(), weekly_path.clone()],
    };

    store.register_own(&spec(&daily_path, daily)).unwrap();
    store.register_own(&spec(&weekly_path, weekly)).unwrap();

    let listing: TaskListing = store.tasks(&CancelToken::new()).unwrap();
    let program: PathBuf = std::env::current_exe().unwrap();

    for path in [&daily_path, &weekly_path] {
        let task = listed(&listing, path);

        assert_eq!(task.state, TaskState::Enabled);
        assert!(!task.hidden);
        assert_eq!(task.triggers, vec![TaskTriggerKind::Schedule]);
        assert_eq!(task.actions.len(), 1);
        assert_eq!(
            task.actions[0].program.to_os_string(),
            program.clone().into_os_string()
        );
    } // End of for path.

    store.delete_own(&daily_path).unwrap();
    assert!(
        store
            .own_folder_exists(&WideText::from_str_units(&folder))
            .unwrap()
    );
    store.delete_own(&weekly_path).unwrap();
    drop(guard);

    assert_eq!(
        store.state(&weekly_path).unwrap_err().kind(),
        OsErrorKind::NotFound
    );
    assert!(
        !store
            .own_folder_exists(&WideText::from_str_units(&folder))
            .unwrap()
    );
} // End of fn scheduled_tasks_register_with_triggers_and_delete_with_their_folder.

#[test]
#[cfg(test)]
fn foreign_paths_are_refused_without_the_opt_in() {
    // Pure check: the store refuses a path outside the own folders before any COM call.
    let store = WindowsTaskStore::new();
    let foreign = TaskPath(WideText::from(r"\Microsoft\Windows\Defrag\ScheduledDefrag"));
    let daily = TaskSchedule::Daily {
        at: TimeOfDay::new(1, 0).unwrap(),
    };

    assert_eq!(
        store
            .register_own(&spec(&foreign, daily))
            .unwrap_err()
            .kind(),
        OsErrorKind::Unsupported
    );
    assert_eq!(
        store.delete_own(&foreign).unwrap_err().kind(),
        OsErrorKind::Unsupported
    );
} // End of fn foreign_paths_are_refused_without_the_opt_in.

#[cfg(test)]
/// Deletes a task registered by `schtasks` (not Candor's, so `delete_own` refuses it), then
/// lets `delete_own` remove the emptied own folders.
struct ForeignTaskGuard {
    /// The task path.
    path: TaskPath,
} // End of struct ForeignTaskGuard.

#[cfg(test)]
impl Drop for ForeignTaskGuard {
    fn drop(&mut self) {
        let name: String = String::from_utf16_lossy(self.path.0.units());
        let deleted = std::process::Command::new("schtasks")
            .args(["/Delete", "/TN", name.as_str(), "/F"])
            .output();

        if let Err(error) = deleted {
            eprintln!("could not delete test task {name}: {error}");
        } // End of if let deleted.

        // The task is gone now, so this only removes the emptied own folders.
        if let Err(error) = WindowsTaskStore::new().delete_own(&self.path) {
            eprintln!("could not remove the folders of {name}: {error:?}");
        } // End of if let delete_own.
    } // End of fn drop.
} // End of impl Drop for ForeignTaskGuard.

#[test]
#[cfg(test)]
fn tasks_of_another_author_in_an_own_folder_are_neither_replaced_nor_deleted() {
    if !real_os_enabled("tasks_of_another_author_in_an_own_folder_are_neither_replaced_nor_deleted")
    {
        return;
    } // End of if not enabled.

    let store = WindowsTaskStore::new();
    let name: String = format!(r"\CandorTest\P5Foreign-{}\Foreign", std::process::id());
    let path = TaskPath(WideText::from_str_units(&name));
    let program: String = format!(
        "\"{}\" {NEVER_RUN}",
        std::env::current_exe().unwrap().display()
    );
    let _guard = ForeignTaskGuard { path: path.clone() };
    let created = std::process::Command::new("schtasks")
        .args(["/Create", "/TN", name.as_str(), "/TR", program.as_str()])
        .args(["/SC", "ONCE", "/ST", "23:59", "/F"])
        .output()
        .unwrap();
    let daily = TaskSchedule::Daily {
        at: TimeOfDay::new(1, 0).unwrap(),
    };

    assert!(created.status.success(), "{created:?}");
    assert_eq!(
        store.register_own(&spec(&path, daily)).unwrap_err().kind(),
        OsErrorKind::Unsupported
    );
    assert_eq!(
        store.delete_own(&path).unwrap_err().kind(),
        OsErrorKind::Unsupported
    );
    let listing: TaskListing = store.tasks(&CancelToken::new()).unwrap();
    let kept = listed(&listing, &path);
    assert_ne!(
        kept.author,
        Some(WideText::from_str_units("Candor")),
        "the foreign task was replaced"
    );
} // End of fn tasks_of_another_author_in_an_own_folder_are_neither_replaced_nor_deleted.
