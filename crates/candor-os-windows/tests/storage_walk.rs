//! Integration tests of the Windows walker on sandbox trees under `CANDOR_TEST_ROOT`.
//!
//! Each test builds its own tree in a fresh sandbox (removed on drop) and never reads any
//! other folder. When `CANDOR_TEST_ROOT` is not set the tests are skipped with a logged
//! reason. Lines starting with `MEASURE` are copied into the phase results file.

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use candor_os::{
    CancelToken, ContentReader, EntryKind, EntryMetadata, FileAttributes, FileKey, OsErrorKind,
    PathProbe, PathState, ReparseTag, VolumeSource,
};
use candor_os_windows::content::WindowsContentReader;
use candor_os_windows::probe::WindowsPathProbe;
use candor_os_windows::walker::{LinkCountMode, WindowsVolumeSource, compressed_size};
use candor_testkit::windows_fixtures::{
    SymlinkOutcome, WofAlgorithm, compress_ntfs, compress_wof, create_dir_symlink,
    create_hard_link, create_junction, deny_listing, make_sparse,
};
use candor_testkit::{EntryTimes, Sandbox, SandboxError};

const MIB: u64 = 1024 * 1024;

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
fn list(source: &WindowsVolumeSource, dir: &Path) -> HashMap<OsString, EntryMetadata> {
    let listing = source.read_dir(dir, &CancelToken::new()).unwrap();

    assert!(
        listing.issues.is_empty(),
        "issues in {}: {:?}",
        dir.display(),
        listing.issues
    );
    listing
        .entries
        .into_iter()
        .map(|entry| (entry.name.clone(), entry))
        .collect()
} // End of fn list.

#[cfg(test)]
fn entry<'a>(entries: &'a HashMap<OsString, EntryMetadata>, name: &str) -> &'a EntryMetadata {
    entries
        .get(&OsString::from(name))
        .unwrap_or_else(|| panic!("{name} missing from {:?}", entries.keys()))
} // End of fn entry.

/// Walks a tree the way the scanner does: descends into plain folders only.
#[cfg(test)]
fn walk(source: &WindowsVolumeSource, root: &Path) -> Vec<(PathBuf, EntryMetadata)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let listing = source.read_dir(&dir, &CancelToken::new()).unwrap();

        assert!(listing.issues.is_empty(), "issues: {:?}", listing.issues);
        for item in listing.entries {
            let path = dir.join(&item.name);

            if item.kind() == EntryKind::Directory {
                pending.push(path.clone());
            }
            found.push((path, item));
        }
    }
    found
} // End of fn walk.

#[test]
fn listing_reports_sizes_keys_times_and_kinds() {
    let Some(sandbox) = sandbox("walk-basic") else {
        return;
    };
    let tree = sandbox.tree();
    tree.file("data.bin", 5000).unwrap();
    tree.dir("sub").unwrap();
    let source = WindowsVolumeSource::new();

    let entries = list(&source, sandbox.path());

    assert_eq!(entries.len(), 2);
    let file = entry(&entries, "data.bin");
    assert_eq!(file.kind(), EntryKind::File);
    assert_eq!(file.logical_size, 5000);
    assert!(file.allocated_size.unwrap() >= 5000);
    assert!(file.file_key.is_some());
    assert!(file.times.last_write.is_some() && file.times.created.is_some());
    assert_eq!(file.link_count, None, "keys-only mode opens no file");
    assert_eq!(entry(&entries, "sub").kind(), EntryKind::Directory);

    let root = source.metadata(&sandbox.path().join("data.bin")).unwrap();
    assert_eq!(
        root.file_key, file.file_key,
        "listing and metadata keys agree"
    );
    assert_eq!(root.logical_size, 5000);
    assert_eq!(root.link_count, Some(1));
} // End of fn listing_reports_sizes_keys_times_and_kinds.

#[test]
fn hard_links_share_one_file_key_and_report_their_link_count() {
    let Some(sandbox) = sandbox("walk-hardlinks") else {
        return;
    };
    let tree = sandbox.tree();
    tree.file("a/original.bin", 3000).unwrap();
    tree.file("other.bin", 3000).unwrap();
    create_hard_link(&sandbox, "b-link.bin", "a/original.bin").unwrap();
    let source = WindowsVolumeSource::new().with_link_counts(LinkCountMode::OpenEachFile);

    let found = walk(&source, sandbox.path());

    let files: Vec<&EntryMetadata> = found
        .iter()
        .map(|(_, item)| item)
        .filter(|item| item.kind() == EntryKind::File)
        .collect();
    let keys: HashSet<FileKey> = files.iter().map(|item| item.file_key.unwrap()).collect();
    assert_eq!(files.len(), 3, "three names");
    assert_eq!(keys.len(), 2, "two files: the hard link shares its key");
    let linked: Vec<&&EntryMetadata> = files
        .iter()
        .filter(|item| item.link_count == Some(2))
        .collect();
    assert_eq!(linked.len(), 2);
    assert_eq!(linked[0].file_key, linked[1].file_key);
} // End of fn hard_links_share_one_file_key_and_report_their_link_count.

#[test]
fn junction_is_listed_as_a_link_and_never_followed() {
    let Some(sandbox) = sandbox("walk-junction") else {
        return;
    };
    let tree = sandbox.tree();
    tree.file("real/inside.bin", 100).unwrap();
    create_junction(&sandbox, "real/loop", sandbox.path()).unwrap();
    create_junction(&sandbox, "to-real", "real").unwrap();
    let source = WindowsVolumeSource::new();

    let found = walk(&source, sandbox.path());

    let inside: Vec<_> = found
        .iter()
        .filter(|(path, _)| path.ends_with("inside.bin"))
        .collect();
    assert_eq!(
        inside.len(),
        1,
        "the file behind two junctions is seen once"
    );
    let links: Vec<_> = found
        .iter()
        .filter(|(_, item)| item.kind() == EntryKind::Junction)
        .collect();
    assert_eq!(links.len(), 2);
    assert!(
        links
            .iter()
            .all(|(_, item)| item.reparse_tag == Some(ReparseTag(ReparseTag::MOUNT_POINT)))
    );

    let through = source.read_dir(&sandbox.path().join("to-real"), &CancelToken::new());
    assert_eq!(through.unwrap_err().kind(), OsErrorKind::ReparseNotFollowed);
} // End of fn junction_is_listed_as_a_link_and_never_followed.

#[test]
fn symlink_is_listed_as_a_link_or_skipped_with_a_reason() {
    let Some(sandbox) = sandbox("walk-symlink") else {
        return;
    };
    sandbox.tree().file("target/x.bin", 10).unwrap();
    let outcome = create_dir_symlink(&sandbox, "link", "target").unwrap();
    let SymlinkOutcome::Created(link) = outcome else {
        eprintln!("skipped symlink test: creating symlinks needs Developer Mode or admin rights");
        return;
    };
    let source = WindowsVolumeSource::new();

    let entries = list(&source, sandbox.path());

    assert_eq!(entry(&entries, "link").kind(), EntryKind::Symlink);
    let through = source.read_dir(&link, &CancelToken::new());
    assert_eq!(through.unwrap_err().kind(), OsErrorKind::ReparseNotFollowed);
} // End of fn symlink_is_listed_as_a_link_or_skipped_with_a_reason.

#[test]
fn path_over_260_characters_is_listed_and_read() {
    let Some(sandbox) = sandbox("walk-longpath") else {
        return;
    };
    let segment = "a-fairly-long-folder-name-to-pass-max-path-quickly-0123456789";
    let relative: PathBuf = (0..5).map(|_| segment).collect();
    let file_relative = relative.join("deep-file.bin");
    let deep_file = sandbox.tree().file(&file_relative, 1234).unwrap();
    assert!(
        deep_file.as_os_str().len() > 300,
        "path is {} long",
        deep_file.as_os_str().len()
    );
    let source = WindowsVolumeSource::new();

    let found = walk(&source, sandbox.path());

    let deep: Vec<_> = found
        .iter()
        .filter(|(path, _)| path.ends_with("deep-file.bin"))
        .collect();
    assert_eq!(deep.len(), 1);
    assert_eq!(deep[0].1.logical_size, 1234);
    assert_eq!(source.metadata(&deep_file).unwrap().logical_size, 1234);
    let state = WindowsPathProbe::new().path_state(&deep_file).unwrap();
    assert!(
        matches!(state, PathState::Present(_)),
        "long path probed: {state:?}"
    );
    let handle = WindowsContentReader::new().open(&deep_file).unwrap();
    assert_eq!(handle.size(), 1234);
} // End of fn path_over_260_characters_is_listed_and_read.

#[test]
fn folder_with_a_deny_entry_is_reported_unreadable() {
    let Some(sandbox) = sandbox("walk-deny") else {
        return;
    };
    sandbox.tree().file("locked/secret.bin", 10).unwrap();
    let guard = deny_listing(&sandbox, "locked").unwrap();
    let source = WindowsVolumeSource::new();

    let entries = list(&source, sandbox.path());
    let denied = source.read_dir(guard.path(), &CancelToken::new());

    guard.restore().unwrap();
    assert_eq!(entry(&entries, "locked").kind(), EntryKind::Directory);
    assert_eq!(denied.unwrap_err().kind(), OsErrorKind::AccessDenied);
    assert_eq!(
        list(&source, &sandbox.path().join("locked")).len(),
        1,
        "restored"
    );
} // End of fn folder_with_a_deny_entry_is_reported_unreadable.

#[test]
fn compressed_and_wof_files_report_their_true_allocated_size() {
    let Some(sandbox) = sandbox("walk-compact") else {
        return;
    };
    let tree = sandbox.tree();
    let size = 2 * MIB;
    for name in ["plain.bin", "ntfs.bin", "wof.bin"] {
        tree.file_filled(name, size, b'c').unwrap();
    }
    compress_ntfs(&sandbox, "ntfs.bin").unwrap();
    compress_wof(&sandbox, "wof.bin", WofAlgorithm::Xpress4k).unwrap();
    let source = WindowsVolumeSource::new();

    let entries = list(&source, sandbox.path());

    for name in ["plain.bin", "ntfs.bin", "wof.bin"] {
        let item = entry(&entries, name);
        let path = sandbox.path().join(name);
        let by_metadata = source.metadata(&path).unwrap();
        eprintln!(
            "MEASURE {name}: logical={} listing_allocated={:?} metadata_allocated={:?} \
             GetCompressedFileSizeW={} attributes=0x{:X} tag={:?} kind={:?}",
            item.logical_size,
            item.allocated_size,
            by_metadata.allocated_size,
            compressed_size(&path).unwrap(),
            item.attributes.0,
            item.reparse_tag,
            item.kind(),
        );
        assert_eq!(item.logical_size, size);
        assert_eq!(item.kind(), EntryKind::File, "WOF files are plain files");
        assert_eq!(item.allocated_size, by_metadata.allocated_size);
    }
    assert!(entry(&entries, "plain.bin").allocated_size.unwrap() >= size);
    assert!(
        entry(&entries, "ntfs.bin")
            .attributes
            .contains(FileAttributes::COMPRESSED)
    );
    assert!(entry(&entries, "ntfs.bin").allocated_size.unwrap() < size);
    // Measured: WOF files are listed with no reparse attribute or tag and AllocationSize 0;
    // the walker finds them by allocation below length and asks GetCompressedFileSizeW.
    assert!(entry(&entries, "wof.bin").allocated_size.unwrap() < size);
} // End of fn compressed_and_wof_files_report_their_true_allocated_size.

#[test]
fn sparse_file_allocates_only_its_written_ranges() {
    let Some(sandbox) = sandbox("walk-sparse") else {
        return;
    };
    let size = 4 * MIB;
    sandbox.tree().file("sparse.bin", size).unwrap();
    make_sparse(&sandbox, "sparse.bin", 0, 3 * MIB).unwrap();
    let source = WindowsVolumeSource::new();

    let entries = list(&source, sandbox.path());

    let item = entry(&entries, "sparse.bin");
    eprintln!(
        "MEASURE sparse.bin: logical={} allocated={:?} attributes=0x{:X}",
        item.logical_size, item.allocated_size, item.attributes.0
    );
    assert!(item.attributes.contains(FileAttributes::SPARSE_FILE));
    assert_eq!(item.logical_size, size);
    assert!(item.allocated_size.unwrap() <= MIB);
} // End of fn sparse_file_allocates_only_its_written_ranges.

#[test]
fn a_scan_leaves_last_access_times_unchanged() {
    let Some(sandbox) = sandbox("walk-last-access") else {
        return;
    };
    let tree = sandbox.tree();
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
    let times = EntryTimes {
        accessed: Some(old),
        ..EntryTimes::default()
    };
    tree.file("top/mid/deep.bin", 4096).unwrap();
    tree.file("top/side.bin", 10).unwrap();
    let paths = ["top/mid/deep.bin", "top/side.bin", "top/mid", "top"];
    for relative in paths {
        tree.set_times(relative, times).unwrap();
    }
    let source = WindowsVolumeSource::new().with_link_counts(LinkCountMode::OpenEachFile);

    let found = walk(&source, sandbox.path());
    for relative in paths {
        source.metadata(&sandbox.path().join(relative)).unwrap();
    }

    assert_eq!(found.len(), 4);
    assert_eq!(
        source.last_access_unsuppressed(),
        0,
        "every folder handle froze its time"
    );
    for relative in paths {
        let accessed = std::fs::metadata(sandbox.path().join(relative))
            .unwrap()
            .accessed()
            .unwrap();
        assert_eq!(accessed, old, "{relative} last access changed");
    }
} // End of fn a_scan_leaves_last_access_times_unchanged.

#[test]
fn a_cancelled_token_stops_the_listing() {
    let Some(sandbox) = sandbox("walk-cancel") else {
        return;
    };
    sandbox.tree().file("x.bin", 1).unwrap();
    let token = CancelToken::new();
    token.cancel();

    let result = WindowsVolumeSource::new().read_dir(sandbox.path(), &token);

    assert_eq!(result.unwrap_err().kind(), OsErrorKind::Cancelled);
} // End of fn a_cancelled_token_stops_the_listing.

#[test]
fn listing_a_file_is_refused_at_once() {
    let Some(sandbox) = sandbox("walk-file-as-folder") else {
        return;
    };
    let file = sandbox.tree().file("plain.bin", 10).unwrap();
    let started = std::time::Instant::now();

    let result = WindowsVolumeSource::new().read_dir(&file, &CancelToken::new());

    assert!(result.is_err());
    assert_ne!(result.unwrap_err().kind(), OsErrorKind::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(2));
} // End of fn listing_a_file_is_refused_at_once.

#[test]
fn a_name_with_an_unpaired_surrogate_is_listed_and_read() {
    use std::os::windows::ffi::OsStringExt;

    let Some(sandbox) = sandbox("walk-surrogate") else {
        return;
    };
    let units: Vec<u16> = "a".encode_utf16().chain([0xD800, 0x62]).collect();
    let name = OsString::from_wide(&units);
    let path = sandbox.path().join(&name);
    std::fs::write(&path, [7_u8; 5]).unwrap();
    let source = WindowsVolumeSource::new();

    let entries = list(&source, sandbox.path());
    let listed = entries.get(&name).expect("surrogate name listed");
    let read = source.metadata(&path).unwrap();

    assert_eq!(listed.logical_size, 5);
    assert_eq!(read.logical_size, 5);
    assert_eq!(read.file_key, listed.file_key);
} // End of fn a_name_with_an_unpaired_surrogate_is_listed_and_read.

#[test]
fn reading_a_missing_folder_is_an_error_not_an_empty_listing() {
    let Some(sandbox) = sandbox("walk-missing") else {
        return;
    };
    let missing = sandbox.path().join("not-here");

    let result = WindowsVolumeSource::new().read_dir(&missing, &CancelToken::new());

    assert_eq!(result.unwrap_err().kind(), OsErrorKind::NotFound);
} // End of fn reading_a_missing_folder_is_an_error_not_an_empty_listing.

#[test]
fn the_test_volume_is_listed_with_the_serial_its_file_keys_carry() {
    let Some(sandbox) = sandbox("walk-volumes") else {
        return;
    };
    sandbox.tree().file("k.bin", 1).unwrap();
    let source = WindowsVolumeSource::new();
    let key = entry(&list(&source, sandbox.path()), "k.bin")
        .file_key
        .unwrap();

    let volumes = source.volumes().unwrap();
    let plain_text = sandbox.path().to_string_lossy().replace(r"\\?\", "");
    let plain_path = PathBuf::from(plain_text);

    let holding = volumes
        .iter()
        .filter(|volume| {
            volume
                .mount_points
                .iter()
                .any(|mount| plain_path.starts_with(mount))
        })
        .max_by_key(|volume| {
            volume
                .mount_points
                .iter()
                .map(|m| m.as_os_str().len())
                .max()
        })
        .unwrap();
    eprintln!(
        "MEASURE test volume: fs={} cluster={:?} total={} free={} media={:?} system={}",
        holding.file_system,
        holding.cluster_size,
        holding.total_bytes,
        holding.free_bytes,
        holding.media,
        holding.is_system
    );
    assert_eq!(holding.serial, Some(key.volume));
    assert!(holding.cluster_size.is_some_and(|size| size >= 512));
    assert!(
        !holding.is_system,
        "the sandbox is never on the system volume"
    );
} // End of fn the_test_volume_is_listed_with_the_serial_its_file_keys_carry.
