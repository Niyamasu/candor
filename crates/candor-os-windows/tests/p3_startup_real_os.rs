//! Phase 3 real-OS checks of the startup store and the task store, run only with
//! `CANDOR_REAL_OS_TESTS=1` (and `CANDOR_TEST_ROOT` for the sandbox folder).
//!
//! They write only below `HKCU\Software\CandorTest\<name>` (deleted afterwards by a guard,
//! also when an assertion fails) and only the `\CandorTest\` task folder (the task and the
//! emptied folder are deleted afterwards by a guard). No real Run, RunOnce, StartupApproved
//! key, Startup folder or task is read for writing; nothing here needs administrator rights.

#![cfg(windows)]
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use candor_os::{
    ApprovedKind, ApprovedSlot, CancelToken, OsErrorKind, OwnTaskSpec, RegistryView, StartupEntry,
    StartupListing, StartupScope, StartupSource, StartupStore, TaskListing, TaskPath, TaskState,
    TaskStore, WideText,
};
use candor_os_windows::elevation::VolumeCachesKey;
use candor_os_windows::registry::set_test_binary_value;
use candor_os_windows::startup::{StartupRoots, WindowsStartupStore, is_approved_write_allowed};
use candor_os_windows::tasks::WindowsTaskStore;
use candor_testkit::{Sandbox, SandboxError};

/// The opt-in variable for tests that change real (test-only) OS state.
const REAL_OS_TESTS_VAR: &str = "CANDOR_REAL_OS_TESTS";

/// An approval value as Task Manager writes it for a disabled entry: 0x03 and a FILETIME.
const DISABLED_VALUE: [u8; 12] = [3, 0, 0, 0, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0x01];

/// The bytes of the fake shortcut in the sandbox Startup folder.
const FAKE_SHORTCUT: &[u8] = b"L\0\0\0candor test shortcut";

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
/// A sandbox, or `None` (test skipped) when `CANDOR_TEST_ROOT` is not set.
fn sandbox(name: &str) -> Option<Sandbox> {
    match Sandbox::new(name) {
        Ok(created) => Some(created),
        Err(SandboxError::RootNotSet) => {
            eprintln!("skipped {name}: CANDOR_TEST_ROOT is not set");
            None
        }
        Err(other) => panic!("cannot create sandbox {name}: {other}"),
    } // End of match Sandbox::new.
} // End of fn sandbox.

#[cfg(test)]
/// Deletes `HKCU\Software\CandorTest\<name>` when dropped, also after a failed assertion.
struct TestKeyGuard {
    /// The test key name.
    name: String,
} // End of struct TestKeyGuard.

#[cfg(test)]
impl TestKeyGuard {
    /// Creates `HKCU\Software\CandorTest\<name>` with the given subkeys.
    fn create(name: &str, subkeys: &[&str]) -> Self {
        let created = VolumeCachesKey::create_test_key(name, subkeys).unwrap();

        drop(created);
        Self {
            name: name.to_owned(),
        }
    } // End of fn create.

    /// `Software\CandorTest\<name>`.
    fn path(&self) -> WideText {
        WideText::from_str_units(&format!(r"Software\CandorTest\{}", self.name))
    } // End of fn path.
} // End of impl TestKeyGuard.

#[cfg(test)]
impl Drop for TestKeyGuard {
    fn drop(&mut self) {
        let deleted = VolumeCachesKey::delete_test_key(&self.name);

        if let Err(error) = deleted {
            eprintln!("could not delete test key {}: {error:?}", self.name);
        } // End of if let deleted.
    } // End of fn drop.
} // End of impl Drop for TestKeyGuard.

#[cfg(test)]
/// Deletes an own test task (and its emptied folder) when dropped.
struct TaskGuard {
    /// The task path.
    path: TaskPath,
} // End of struct TaskGuard.

#[cfg(test)]
impl Drop for TaskGuard {
    fn drop(&mut self) {
        let deleted = WindowsTaskStore::new().delete_own(&self.path);

        if let Err(error) = deleted {
            eprintln!("could not delete test task {}: {error:?}", self.path.0);
        } // End of if let deleted.
    } // End of fn drop.
} // End of impl Drop for TaskGuard.

#[cfg(test)]
/// The user-scope slot of `name` in `kind`.
fn user_slot(kind: ApprovedKind, name: &str) -> ApprovedSlot {
    ApprovedSlot {
        scope: StartupScope::User,
        kind,
        value_name: WideText::from(name),
    }
} // End of fn user_slot.

#[cfg(test)]
/// Writes a binary Run value under the test key's `User\Run`.
fn write_test_run_value(key: &WideText, name: &str, data: &[u8]) {
    let run_path = WideText::from_str_units(&format!(r"{key}\User\Run"));

    set_test_binary_value(
        &run_path,
        &WideText::from(name),
        data,
        candor_os::OsOperation::WriteStartupApproved,
    )
    .unwrap();
} // End of fn write_test_run_value.

#[cfg(test)]
/// Fills the sandbox Startup folder: one shortcut, a `desktop.ini` and a subfolder.
fn fill_startup_folder(root: &Path) -> PathBuf {
    let folder: PathBuf = root.join("UserStartup");

    std::fs::create_dir_all(folder.join("Sub")).unwrap();
    std::fs::write(folder.join("Tool.lnk"), FAKE_SHORTCUT).unwrap();
    std::fs::write(folder.join("desktop.ini"), b"[.ShellClassInfo]").unwrap();
    folder
} // End of fn fill_startup_folder.

#[cfg(test)]
/// The entry named `name` from `source`.
fn find_entry<'a>(
    listing: &'a StartupListing,
    source: StartupSource,
    name: &str,
) -> &'a StartupEntry {
    let wanted = WideText::from(name);

    listing
        .entries
        .iter()
        .find(|entry| entry.source == source && entry.name == wanted)
        .unwrap()
} // End of fn find_entry.

#[test]
#[cfg(test)]
fn startup_approved_round_trip_stays_under_the_test_key() {
    if !real_os_enabled("startup_approved_round_trip_stays_under_the_test_key") {
        return;
    } // End of if not enabled.

    let Some(sandbox) = sandbox("p3-startup-approved") else {
        return;
    }; // End of let-else sandbox.
    let name: String = format!("p3-startup-{}", std::process::id());
    let guard = TestKeyGuard::create(
        &name,
        &[
            r"User\Run",
            r"User\Approved\Run",
            r"User\Approved\Run32",
            r"User\Approved\StartupFolder",
            r"Machine\Approved\Run",
        ],
    );
    let key: WideText = guard.path();
    let roots = StartupRoots::under_test_key(&key, sandbox.path()).unwrap();
    let store = WindowsStartupStore::with_roots(roots);
    let run_slot: ApprovedSlot = user_slot(ApprovedKind::Run, "CandorTestTool");
    let folder_slot: ApprovedSlot = user_slot(ApprovedKind::StartupFolder, "Tool.lnk");

    fill_startup_folder(sandbox.path());
    write_test_run_value(&key, "CandorTestTool", &[0x41, 0x00]);

    // Absent first, then exactly the bytes written.
    assert_eq!(store.read_approved(&run_slot).unwrap(), None);
    store
        .write_approved(&run_slot, Some(&DISABLED_VALUE))
        .unwrap();
    store
        .write_approved(&folder_slot, Some(&[2, 0, 0, 0]))
        .unwrap();
    assert_eq!(
        store.read_approved(&run_slot).unwrap(),
        Some(DISABLED_VALUE.to_vec())
    );

    let listing: StartupListing = store.entries(&CancelToken::new()).unwrap();
    let run_source = StartupSource::Run {
        scope: StartupScope::User,
        view: RegistryView::Native,
    };
    let folder_source = StartupSource::StartupFolder {
        scope: StartupScope::User,
    };
    let run_entry: &StartupEntry = find_entry(&listing, run_source, "CandorTestTool");
    let shortcut: &StartupEntry = find_entry(&listing, folder_source, "Tool.lnk");
    let desktop_ini = WideText::from("desktop.ini");

    assert!(listing.issues.is_empty(), "{:?}", listing.issues);
    assert_eq!(listing.entries.len(), 2);
    assert_eq!(run_entry.approved, Some(DISABLED_VALUE.to_vec()));
    assert_eq!(run_entry.approved_slot.as_ref(), Some(&run_slot));
    assert_eq!(shortcut.shortcut.as_deref(), Some(FAKE_SHORTCUT));
    assert_eq!(shortcut.approved, Some(vec![2, 0, 0, 0]));
    assert!(
        listing
            .entries
            .iter()
            .all(|entry| entry.name != desktop_ini)
    );

    // None deletes; deleting an absent value succeeds.
    store.write_approved(&run_slot, None).unwrap();
    store.write_approved(&run_slot, None).unwrap();
    assert_eq!(store.read_approved(&run_slot).unwrap(), None);

    // A machine-scope write is refused and leaves the (test) machine key untouched.
    let machine_slot = ApprovedSlot {
        scope: StartupScope::Machine,
        kind: ApprovedKind::Run,
        value_name: WideText::from("CandorTestTool"),
    };
    let refused = store
        .write_approved(&machine_slot, Some(&[2, 0, 0, 0]))
        .unwrap_err();

    assert_eq!(refused.kind(), OsErrorKind::Unsupported);
    assert_eq!(store.read_approved(&machine_slot).unwrap(), None);
    drop(guard);
} // End of fn startup_approved_round_trip_stays_under_the_test_key.

#[test]
#[cfg(test)]
fn approved_write_into_a_missing_subkey_is_refused_without_creating_it() {
    if !real_os_enabled("approved_write_into_a_missing_subkey_is_refused_without_creating_it") {
        return;
    } // End of if not enabled.

    let Some(sandbox) = sandbox("p3-startup-missing") else {
        return;
    }; // End of let-else sandbox.
    let name: String = format!("p3-startup-missing-{}", std::process::id());
    let guard = TestKeyGuard::create(&name, &[r"User\Approved"]);
    let key: WideText = guard.path();
    let store = WindowsStartupStore::with_roots(
        StartupRoots::under_test_key(&key, sandbox.path()).unwrap(),
    );
    let slot: ApprovedSlot = user_slot(ApprovedKind::Run32, "Nothing");
    let error = store
        .write_approved(&slot, Some(&[2, 0, 0, 0]))
        .unwrap_err();

    assert_eq!(error.kind(), OsErrorKind::NotFound);
    assert_eq!(store.read_approved(&slot).unwrap(), None);
    drop(guard);
} // End of fn approved_write_into_a_missing_subkey_is_refused_without_creating_it.

#[test]
#[cfg(test)]
fn own_task_registers_toggles_and_deletes_with_its_folder() {
    if !real_os_enabled("own_task_registers_toggles_and_deletes_with_its_folder") {
        return;
    } // End of if not enabled.

    let store = WindowsTaskStore::new();
    let path = TaskPath(WideText::from_str_units(&format!(
        r"\CandorTest\P3Startup-{}",
        std::process::id()
    )));
    let program: PathBuf = std::env::current_exe().unwrap();
    let spec = OwnTaskSpec {
        path: path.clone(),
        program: program.clone(),
        arguments: WideText::from("--candor-never-run"),
        schedule: None,
    };

    // The guard exists before registering, so a half-done registration is cleaned too.
    let guard = TaskGuard { path: path.clone() };

    store.register_own(&spec).unwrap();

    assert_eq!(store.state(&path).unwrap(), TaskState::Enabled);
    store.set_state(&path, TaskState::Disabled).unwrap();
    assert_eq!(store.state(&path).unwrap(), TaskState::Disabled);
    store.set_state(&path, TaskState::Enabled).unwrap();
    assert_eq!(store.state(&path).unwrap(), TaskState::Enabled);

    let started = std::time::Instant::now();
    let listing: TaskListing = store.tasks(&CancelToken::new()).unwrap();
    let elapsed_ms: u128 = started.elapsed().as_millis();
    let own = listing.tasks.iter().find(|task| task.path == path).unwrap();
    let hidden: usize = listing.tasks.iter().filter(|task| task.hidden).count();

    eprintln!(
        "measured: tasks={} hidden={} unreadable_folders={} list_ms={elapsed_ms}",
        listing.tasks.len(),
        hidden,
        listing.unreadable_folders.len()
    );
    assert_eq!(own.actions.len(), 1);
    assert_eq!(
        own.actions[0].program.to_os_string(),
        program.into_os_string()
    );
    assert!(own.triggers.is_empty());

    store.delete_own(&path).unwrap();
    drop(guard);

    let missing = store.state(&path).unwrap_err();

    assert_eq!(missing.kind(), OsErrorKind::NotFound);
    assert!(
        !store
            .own_folder_exists(&WideText::from(r"\CandorTest"))
            .unwrap()
    );
} // End of fn own_task_registers_toggles_and_deletes_with_its_folder.

#[test]
#[cfg(test)]
fn guards_refuse_real_keys_and_foreign_tasks_without_the_opt_in() {
    // Pure checks only: without the opt-in no real store is called, so a regressed guard
    // cannot reach a real task or an HKLM key.
    let real_key = WideText::from(r"Software\Microsoft\Windows\CurrentVersion");
    let roots = StartupRoots::under_test_key(&real_key, Path::new(r"D:\CandorTestRoot\x"));
    let foreign = TaskPath(WideText::from(r"\Microsoft\Windows\Defrag\ScheduledDefrag"));
    let real_roots = StartupRoots::real();

    assert_eq!(roots.unwrap_err().kind(), OsErrorKind::InvalidData);
    assert!(!foreign.is_own());
    assert!(!is_approved_write_allowed(
        StartupScope::Machine,
        &real_roots.machine_approved
    ));
    assert!(!is_approved_write_allowed(
        StartupScope::Machine,
        &real_roots.user_approved
    ));
} // End of fn guards_refuse_real_keys_and_foreign_tasks_without_the_opt_in.

#[test]
#[cfg(test)]
fn real_stores_refuse_a_foreign_task_and_a_machine_write() {
    if !real_os_enabled("real_stores_refuse_a_foreign_task_and_a_machine_write") {
        return;
    } // End of if not enabled.

    // A foreign path that does not exist, and test roots: even a regressed guard could only
    // reach a missing task or a key below HKCU\Software\CandorTest.
    let test_key = WideText::from(r"Software\CandorTest\p3-guards");
    let roots =
        StartupRoots::under_test_key(&test_key, Path::new(r"D:\CandorTestRoot\p3-guards")).unwrap();
    let startup = WindowsStartupStore::with_roots(roots);
    let store = WindowsTaskStore::new();
    let foreign = TaskPath(WideText::from(r"\NoSuchCandorFolder\X"));
    let machine_slot = ApprovedSlot {
        scope: StartupScope::Machine,
        kind: ApprovedKind::Run32,
        value_name: WideText::from("CandorNeverWritten"),
    };

    assert_eq!(
        store.delete_own(&foreign).unwrap_err().kind(),
        OsErrorKind::Unsupported
    );
    assert_eq!(
        startup
            .write_approved(&machine_slot, None)
            .unwrap_err()
            .kind(),
        OsErrorKind::Unsupported
    );
} // End of fn real_stores_refuse_a_foreign_task_and_a_machine_write.
