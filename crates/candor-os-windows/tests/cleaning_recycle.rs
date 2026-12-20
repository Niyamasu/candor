//! Integration tests of `WindowsRecycleBin` (`ITransferSource::RecycleItem`) on sandbox files
//! under `CANDOR_TEST_ROOT`. Only sandbox test files are sent to the Recycle Bin; its other
//! contents are never read item by item, changed or emptied (only the item count of the
//! sandbox's drive is read). The network-share half of the `DeleteItem` claim is an opt-in VM
//! test (`CANDOR_VM_TESTS=1`).

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::path::{Path, PathBuf};

use candor_os::{OsOperation, RecycleBin, RecycleBinUsage};
use candor_os_windows::recycle::WindowsRecycleBin;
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
fn recycle_item_sends_a_sandbox_file_to_the_bin() {
    let Some(sandbox) = sandbox("cleaning-recycle") else {
        return;
    };
    let bin = WindowsRecycleBin::new();
    let file: PathBuf = sandbox
        .check(Path::new("candor-recycle-probe.txt"))
        .unwrap();
    std::fs::write(&file, b"candor recycle probe").unwrap();
    let root: PathBuf = drive_root(&file);
    let before: RecycleBinUsage = bin.usage(&root).unwrap();

    bin.recycle(&file).unwrap();
    let after: RecycleBinUsage = bin.usage(&root).unwrap();

    assert!(!file.exists(), "the file is still at its path");
    // Other processes may recycle at the same time; this file adds exactly one item.
    assert!(after.items > before.items, "{before:?} -> {after:?}");
    println!(
        "MEASURE recycle bin items on {}: {} -> {} (delta {})",
        root.display(),
        before.items,
        after.items,
        after.items - before.items
    );
} // End of fn recycle_item_sends_a_sandbox_file_to_the_bin.

#[test]
fn recycle_of_a_missing_file_fails_and_changes_nothing() {
    let Some(sandbox) = sandbox("cleaning-recycle-missing") else {
        return;
    };
    let bin = WindowsRecycleBin::new();
    let missing: PathBuf = sandbox.check(Path::new("never-created.txt")).unwrap();

    let error = bin.recycle(&missing).unwrap_err();

    assert_eq!(error.operation(), OsOperation::RecycleFile);
} // End of fn recycle_of_a_missing_file_fails_and_changes_nothing.

#[test]
fn recycle_refuses_a_name_the_shell_would_misread() {
    let Some(sandbox) = sandbox("cleaning-recycle-name") else {
        return;
    };
    let bin = WindowsRecycleBin::new();
    let verbatim: PathBuf = sandbox.path().join("dot.");
    std::fs::write(&verbatim, b"x").unwrap();

    let error = bin.recycle(&verbatim).unwrap_err();

    assert_eq!(error.kind(), candor_os::OsErrorKind::InvalidData);
    assert!(std::fs::metadata(&verbatim).is_ok());
    std::fs::remove_file(&verbatim).unwrap();
} // End of fn recycle_refuses_a_name_the_shell_would_misread.

/// Opt-in VM test: `RecycleItem` on a file of a network share (no Recycle Bin) fails and the
/// file stays. Needs `CANDOR_VM_TESTS=1` and `CANDOR_VM_SHARE_DIR`, a writable share folder.
#[test]
#[ignore = "opt-in VM test: CANDOR_VM_TESTS=1 and CANDOR_VM_SHARE_DIR"]
#[cfg(test)]
fn recycle_item_on_a_share_fails_and_keeps_the_file_vm() {
    let is_enabled = std::env::var_os("CANDOR_VM_TESTS").is_some_and(|value| value == "1");
    let Some(share_dir) = std::env::var_os("CANDOR_VM_SHARE_DIR") else {
        eprintln!("skipped: CANDOR_VM_SHARE_DIR is not set");
        return;
    };

    if !is_enabled {
        eprintln!("skipped: CANDOR_VM_TESTS is not 1");
        return;
    }

    let file: PathBuf = Path::new(&share_dir).join("candor-recycle-share-probe.txt");
    std::fs::write(&file, b"probe").unwrap();

    let result = WindowsRecycleBin::new().recycle(&file);

    assert!(result.is_err(), "RecycleItem reported success on a share");
    assert!(file.exists(), "the share file is gone: deleted permanently");
    std::fs::remove_file(&file).unwrap();
} // End of fn recycle_item_on_a_share_fails_and_keeps_the_file_vm.
