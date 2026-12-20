//! Integration tests of the content reader, the path probe (with shortcut files) and the
//! background-priority guard, on sandbox trees under `CANDOR_TEST_ROOT`.

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use candor_os::{
    CancelToken, ContentReader, EntryKind, OsErrorKind, PathProbe, PathState, VolumeSource,
};
use candor_os_windows::content::WindowsContentReader;
use candor_os_windows::priority::{BackgroundPriority, PriorityScope};
use candor_os_windows::probe::WindowsPathProbe;
use candor_os_windows::walker::WindowsVolumeSource;
use candor_testkit::windows_fixtures::{
    WofAlgorithm, compress_wof, create_junction, make_sparse, write_shortcut,
};
use candor_testkit::{EntryTimes, Sandbox, SandboxError};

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

#[cfg(test)]
fn read_all(path: &Path) -> Vec<u8> {
    let mut handle = WindowsContentReader::new().open(path).unwrap();
    let mut content = Vec::new();
    let mut buffer = vec![0_u8; 7000];
    let mut offset = 0_u64;

    loop {
        let read = handle.read_at(offset, &mut buffer).unwrap();
        if read == 0 {
            break;
        }
        content.extend_from_slice(&buffer[..read]);
        offset += read as u64;
    }
    assert_eq!(content.len() as u64, handle.size());
    content
} // End of fn read_all.

#[test]
fn range_reads_return_the_exact_content_including_wof_and_sparse_files() {
    let Some(sandbox) = sandbox("content-ranges") else {
        return;
    };
    let tree = sandbox.tree();
    let plain = tree.file("plain.bin", 50_000).unwrap();
    let wof = tree.file("wof.bin", 300_000).unwrap();
    let sparse = tree.file("sparse.bin", 200_000).unwrap();
    let expected_plain = std::fs::read(&plain).unwrap();
    let expected_wof = std::fs::read(&wof).unwrap();
    let mut expected_sparse = std::fs::read(&sparse).unwrap();
    compress_wof(&sandbox, "wof.bin", WofAlgorithm::Xpress4k).unwrap();
    make_sparse(&sandbox, "sparse.bin", 0, 65_536).unwrap();
    expected_sparse[..65_536].fill(0);

    assert_eq!(read_all(&plain), expected_plain);
    assert_eq!(
        read_all(&wof),
        expected_wof,
        "WOF content is decompressed, not raw"
    );
    assert_eq!(read_all(&sparse), expected_sparse);

    let mut handle = WindowsContentReader::new().open(&plain).unwrap();
    let mut tail = [0_u8; 16];
    assert_eq!(handle.read_at(49_990, &mut tail).unwrap(), 10);
    assert_eq!(&tail[..10], &expected_plain[49_990..]);
    assert_eq!(
        handle.read_at(60_000, &mut tail).unwrap(),
        0,
        "past the end reads nothing"
    );
} // End of fn range_reads_return_the_exact_content_including_wof_and_sparse_files.

#[test]
fn hashing_reads_leave_the_last_access_time_unchanged() {
    let Some(sandbox) = sandbox("content-last-access") else {
        return;
    };
    let tree = sandbox.tree();
    let file = tree.file("hashed.bin", 100_000).unwrap();
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
    tree.set_times(
        "hashed.bin",
        EntryTimes {
            accessed: Some(old),
            ..EntryTimes::default()
        },
    )
    .unwrap();

    let content = read_all(&file);

    assert_eq!(content.len(), 100_000);
    let accessed = std::fs::metadata(&file).unwrap().accessed().unwrap();
    assert_eq!(accessed, old, "reading changed the last-access time");
} // End of fn hashing_reads_leave_the_last_access_time_unchanged.

#[test]
fn folders_and_junctions_are_refused() {
    let Some(sandbox) = sandbox("content-refusals") else {
        return;
    };
    let folder = sandbox.tree().dir("folder").unwrap();
    let junction = create_junction(&sandbox, "junction", &folder).unwrap();
    let reader = WindowsContentReader::new();

    let folder_error = reader.open(&folder).err().unwrap();
    let junction_error = reader.open(&junction).err().unwrap();
    let missing_error = reader.open(&sandbox.path().join("none.bin")).err().unwrap();

    assert_eq!(folder_error.kind(), OsErrorKind::Unsupported);
    assert_eq!(junction_error.kind(), OsErrorKind::ReparseNotFollowed);
    assert_eq!(missing_error.kind(), OsErrorKind::NotFound);
} // End of fn folders_and_junctions_are_refused.

#[test]
fn valid_and_broken_shortcuts_are_listed_and_their_targets_probed() {
    let Some(sandbox) = sandbox("content-shortcuts") else {
        return;
    };
    let target = sandbox.tree().file("target.txt", 12).unwrap();
    let gone: PathBuf = sandbox.path().join("deleted-target.txt");
    write_shortcut(&sandbox, "valid.lnk", &target).unwrap();
    write_shortcut(&sandbox, "broken.lnk", &gone).unwrap();
    let source = WindowsVolumeSource::new();
    let probe = WindowsPathProbe::new();

    let listing = source
        .read_dir(sandbox.path(), &CancelToken::new())
        .unwrap();

    let shortcuts: Vec<_> = listing
        .entries
        .iter()
        .filter(|item| item.name.to_string_lossy().ends_with(".lnk"))
        .collect();
    assert_eq!(shortcuts.len(), 2);
    assert!(
        shortcuts
            .iter()
            .all(|item| item.kind() == EntryKind::File && item.logical_size > 76)
    );
    assert!(matches!(
        probe.path_state(&target).unwrap(),
        PathState::Present(_)
    ));
    assert_eq!(probe.path_state(&gone).unwrap(), PathState::Missing);
    let deep_gone = sandbox.path().join("no-folder").join("x.txt");
    assert_eq!(probe.path_state(&deep_gone).unwrap(), PathState::Missing);
} // End of fn valid_and_broken_shortcuts_are_listed_and_their_targets_probed.

#[test]
fn a_target_on_an_unmounted_drive_letter_is_not_called_missing() {
    let used: Vec<PathBuf> = WindowsVolumeSource::new()
        .volumes()
        .unwrap()
        .into_iter()
        .flat_map(|volume| volume.mount_points)
        .collect();
    let free_letter = ('E'..='Z')
        .rev()
        .map(|letter| PathBuf::from(format!("{letter}:\\")))
        .find(|root| !used.contains(root) && !root.exists());
    let Some(root) = free_letter else {
        eprintln!("skipped: every drive letter is in use");
        return;
    };

    let state = WindowsPathProbe::new()
        .path_state(&root.join("x.txt"))
        .unwrap();

    assert_eq!(state, PathState::VolumeNotMounted);
} // End of fn a_target_on_an_unmounted_drive_letter_is_not_called_missing.

#[test]
fn process_background_mode_is_entered_and_left() {
    let guard = BackgroundPriority::enter_process().unwrap();

    assert_eq!(guard.scope(), PriorityScope::Process);
    assert!(guard.owns_mode());
    drop(guard);

    let again = BackgroundPriority::enter_process().unwrap();
    assert!(again.owns_mode(), "the first guard ended the mode on drop");
} // End of fn process_background_mode_is_entered_and_left.
