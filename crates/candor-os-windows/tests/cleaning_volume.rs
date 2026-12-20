//! Integration tests of the read-only cleaning probes on sandbox paths under
//! `CANDOR_TEST_ROOT`: free space, sync roots and known folders. Nothing is written outside the
//! sandbox. Lines starting with `MEASURE` are copied into the phase results file.

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::path::{Path, PathBuf};

use candor_os::{FreeSpace, FreeSpaceProbe, KnownFolder, KnownFolders, SyncRootProbe};
use candor_os_windows::free_space::WindowsFreeSpace;
use candor_os_windows::known_folders::WindowsKnownFolders;
use candor_os_windows::sync_root::WindowsSyncRoots;
use candor_testkit::{Sandbox, SandboxError};

#[cfg(test)]
fn sandbox(name: &str) -> Option<Sandbox> {
    match Sandbox::new(name) {
        Ok(created) => Some(created),
        Err(SandboxError::RootNotSet) => {
            eprintln!("skipped {name}: CANDOR_TEST_ROOT is not set");
            None
        }
        Err(other) => panic!("cannot create sandbox {name}: {other}"),
    }
} // End of fn sandbox.

/// The ordinary drive root (`D:\`) of a sandbox path, which may be in `\\?\` form.
#[cfg(test)]
fn drive_root(path: &Path) -> PathBuf {
    let text: String = path.to_string_lossy().into_owned();
    let ordinary: &str = text.strip_prefix(r"\\?\").unwrap_or(&text);

    PathBuf::from(ordinary.chars().take(3).collect::<String>())
} // End of fn drive_root.

#[test]
fn free_space_reads_the_sandbox_volume() {
    let Some(sandbox) = sandbox("cleaning-free-space") else {
        return;
    };
    let probe = WindowsFreeSpace::new();

    let reading: FreeSpace = probe.free_space(sandbox.path()).unwrap();
    let again: FreeSpace = probe.free_space(sandbox.path()).unwrap();

    assert_eq!(reading.volume_root, drive_root(sandbox.path()));
    assert!(reading.free_bytes > 0);
    assert!(reading.free_bytes <= reading.total_bytes);
    assert!(reading.caller_free_bytes <= reading.free_bytes);
    assert!(again.taken_at >= reading.taken_at);
    println!(
        "MEASURE free space {}: free {} B, caller free {} B, total {} B",
        reading.volume_root.display(),
        reading.free_bytes,
        reading.caller_free_bytes,
        reading.total_bytes
    );
} // End of fn free_space_reads_the_sandbox_volume.

#[test]
fn free_space_of_a_missing_file_uses_its_volume() {
    let Some(sandbox) = sandbox("cleaning-free-space-missing") else {
        return;
    };
    let missing: PathBuf = sandbox.check(Path::new(r"no\such\file.txt")).unwrap();

    let reading: FreeSpace = WindowsFreeSpace::new().free_space(&missing).unwrap();

    assert_eq!(reading.volume_root, drive_root(sandbox.path()));
} // End of fn free_space_of_a_missing_file_uses_its_volume.

#[test]
fn sync_root_of_a_sandbox_path_is_none() {
    let Some(sandbox) = sandbox("cleaning-sync-root") else {
        return;
    };
    let probe = WindowsSyncRoots::new();
    let file: PathBuf = sandbox.check(Path::new("plain.txt")).unwrap();
    std::fs::write(&file, b"x").unwrap();

    let for_file = probe.sync_provider(&file).unwrap();
    let for_folder = probe.sync_provider(sandbox.path()).unwrap();
    let cached = probe.sync_provider(&file).unwrap();

    assert_eq!(for_file, None);
    assert_eq!(for_folder, None);
    assert_eq!(cached, None);
} // End of fn sync_root_of_a_sandbox_path_is_none.

#[test]
fn sync_root_of_a_missing_path_is_an_error() {
    let Some(sandbox) = sandbox("cleaning-sync-root-missing") else {
        return;
    };
    let missing: PathBuf = sandbox.check(Path::new("gone.txt")).unwrap();

    let error = WindowsSyncRoots::new().sync_provider(&missing).unwrap_err();

    assert_eq!(error.operation(), candor_os::OsOperation::QuerySyncRoot);
} // End of fn sync_root_of_a_missing_path_is_an_error.

#[test]
fn known_folders_profile_sits_under_user_profiles() {
    let folders = WindowsKnownFolders::new();

    let profile: PathBuf = folders.path(KnownFolder::Profile).unwrap();
    let profiles: PathBuf = folders.path(KnownFolder::UserProfiles).unwrap();
    let downloads: PathBuf = folders.path(KnownFolder::Downloads).unwrap();

    assert_eq!(profile.parent(), Some(profiles.as_path()));
    assert!(downloads.is_absolute());
} // End of fn known_folders_profile_sits_under_user_profiles.
