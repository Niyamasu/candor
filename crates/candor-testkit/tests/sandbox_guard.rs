//! The Sandbox guard against the real environment: files are created only under
//! `CANDOR_TEST_ROOT`, and the user profile, the Windows directory, the system drive and device
//! paths are refused with an error.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use candor_testkit::{EntryTimes, GuardEnv, Refusal, Sandbox, SandboxError};

fn refusal_of(result: Result<PathBuf, SandboxError>) -> Option<Refusal> {
    match result {
        Err(SandboxError::PathRefused { reason, .. }) => Some(reason),
        _ => None,
    } // End of match result.
} // End of fn refusal_of.

#[test]
fn files_are_created_inside_the_sandbox_only() {
    let sandbox = Sandbox::new("guard_inside").unwrap();
    let tree = sandbox.tree();

    let file = tree.file("a/b/c.bin", 100_000).unwrap();
    let same = tree.file_filled("a/same.bin", 10, 7).unwrap();

    assert!(file.starts_with(sandbox.path()));
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 100_000);
    assert_eq!(std::fs::read(&same).unwrap(), vec![7_u8; 10]);
} // End of fn files_are_created_inside_the_sandbox_only.

#[test]
fn times_can_be_set_on_files_and_folders() {
    let sandbox = Sandbox::new("guard_times").unwrap();
    let tree = sandbox.tree();
    let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    tree.file("old.txt", 1).unwrap();
    tree.dir("folder").unwrap();
    let times = EntryTimes {
        modified: Some(old),
        accessed: Some(old),
        created: None,
    };

    tree.set_times("old.txt", times).unwrap();
    tree.set_times("folder", times).unwrap();

    let modified = std::fs::metadata(sandbox.path().join("old.txt"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(modified, old);
} // End of fn times_can_be_set_on_files_and_folders.

#[test]
fn escaping_paths_are_refused() {
    let sandbox = Sandbox::new("guard_escape").unwrap();
    let outside: PathBuf = sandbox.path().parent().unwrap().join("not-mine.txt");

    assert_eq!(
        refusal_of(sandbox.check(&outside)),
        Some(Refusal::OutsideRoot)
    );
    assert_eq!(
        refusal_of(sandbox.check(Path::new("../x"))),
        Some(Refusal::ParentTraversal)
    );
    assert!(sandbox.tree().file(&outside, 1).is_err());
    assert!(!outside.exists());
} // End of fn escaping_paths_are_refused.

#[cfg(windows)]
#[test]
fn profile_windows_system_drive_and_devices_are_refused() {
    let sandbox = Sandbox::new("guard_protected").unwrap();
    let env = GuardEnv::from_env();
    let profile: PathBuf = env.user_profile.clone().unwrap();
    let windows: PathBuf = env.windows_dir.clone().unwrap();
    let drive_root = PathBuf::from(format!("{}\\", env.system_drive.clone().unwrap()));

    let profile_reason = refusal_of(sandbox.check(&profile.join("Documents")));
    let windows_reason = refusal_of(sandbox.check(&windows.join("System32")));
    let drive_reason = refusal_of(sandbox.check(&drive_root));
    let device_reason = refusal_of(sandbox.check(Path::new(r"\\.\C:")));
    let globalroot_reason =
        refusal_of(sandbox.check(Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1")));

    assert!(matches!(
        profile_reason,
        Some(Refusal::UserProfile | Refusal::SystemDrive)
    ));
    assert_eq!(windows_reason, Some(Refusal::WindowsDirectory));
    assert_eq!(drive_reason, Some(Refusal::SystemDrive));
    assert_eq!(device_reason, Some(Refusal::DevicePath));
    assert_eq!(globalroot_reason, Some(Refusal::DevicePath));
} // End of fn profile_windows_system_drive_and_devices_are_refused.

#[test]
fn sandbox_folder_is_removed_on_drop() {
    let sandbox = Sandbox::new("guard_drop").unwrap();
    let path: PathBuf = sandbox.path().to_path_buf();
    sandbox.tree().file("x.bin", 3).unwrap();

    drop(sandbox);

    assert!(!path.exists());
} // End of fn sandbox_folder_is_removed_on_drop.

#[cfg(windows)]
#[test]
fn a_broken_link_inside_the_sandbox_is_refused_not_treated_as_missing() {
    let sandbox = Sandbox::new("guard_broken_link").unwrap();
    let target: PathBuf = sandbox.check(Path::new("target")).unwrap();
    std::fs::create_dir(&target).unwrap();
    candor_testkit::windows_fixtures::create_junction(&sandbox, "link", "target").unwrap();
    std::fs::remove_dir(&target).unwrap();

    let through_link = sandbox.check(Path::new(r"link\new.txt"));
    let beside_link = sandbox.check(Path::new("plain.txt"));

    assert!(through_link.is_err(), "{through_link:?}");
    assert!(beside_link.is_ok());
} // End of fn a_broken_link_inside_the_sandbox_is_refused_not_treated_as_missing.
