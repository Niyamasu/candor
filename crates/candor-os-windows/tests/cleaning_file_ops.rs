//! Integration tests of `WindowsFileOperations` and `WindowsFileIdentity` on sandbox trees
//! under `CANDOR_TEST_ROOT` (never on C:, never on user data).
//!
//! The round trip follows quarantine and restore at OS level: capture, rename into a private
//! store, rename back, apply the captured metadata, then compare content hash, times,
//! attributes, alternate streams and SDDL. When `CANDOR_TEST_ROOT` is not set the tests are
//! skipped with a logged reason.

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::fs::{File, FileTimes};
use std::os::windows::fs::FileTimesExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use candor_os::{
    CapturedMetadata, FileAttributes, FileIdentity, FileOperations, MetadataApplied, OsErrorKind,
    ReparseTag, StreamInfo, VolumeInfo,
};
use candor_os_windows::file_ops::WindowsFileOperations;
use candor_os_windows::identity::WindowsFileIdentity;
use candor_os_windows::security::current_user_sid;
use candor_os_windows::volumes::list_volumes;
use candor_testkit::windows_fixtures::{create_hard_link, create_junction};
use candor_testkit::{Sandbox, SandboxError};
use sha2::{Digest, Sha256};

/// The zone identifier a browser writes on downloads.
const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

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
fn sha256_of(path: &Path) -> Vec<u8> {
    let bytes: Vec<u8> = std::fs::read(path).unwrap();

    Sha256::digest(&bytes).to_vec()
} // End of fn sha256_of.

#[cfg(test)]
fn at(seconds_after_2020: u64) -> SystemTime {
    // 2020-01-01T00:00:00Z.
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800 + seconds_after_2020)
} // End of fn at.

/// Writes content and a Zone.Identifier stream, sets an explicit protected DACL, custom times
/// and read-only + archive; returns the content hash taken before the times are set.
#[cfg(test)]
fn build_rich_file(ops: &WindowsFileOperations, file: &Path, sid: &str) -> Vec<u8> {
    std::fs::write(file, b"quarantine round trip content\r\n").unwrap();

    let mut stream = file.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    std::fs::write(PathBuf::from(stream), ZONE_IDENTIFIER).unwrap();

    let hash: Vec<u8> = sha256_of(file);
    let mut explicit: CapturedMetadata = ops.capture(file).unwrap();
    explicit.sddl = Some(format!("D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;0x1200a9;;;BU)"));
    let applied: MetadataApplied = ops.apply_metadata(file, &explicit).unwrap();
    assert!(applied.dacl);

    let times = FileTimes::new()
        .set_created(at(1_000))
        .set_modified(at(2_000))
        .set_accessed(at(3_000));
    File::options()
        .write(true)
        .open(file)
        .unwrap()
        .set_times(times)
        .unwrap();

    let mut permissions = std::fs::metadata(file).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(file, permissions).unwrap();

    hash
} // End of fn build_rich_file.

#[cfg(test)]
fn clear_read_only(path: &Path) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();

    #[expect(
        clippy::permissions_set_readonly_false,
        reason = "test cleanup of a sandbox file"
    )]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions).unwrap();
} // End of fn clear_read_only.

/// The SIDs named by the ACEs of the DACL part of `sddl`.
#[cfg(test)]
fn dacl_sids(sddl: &str) -> Vec<String> {
    let dacl: &str = sddl.split("D:").nth(1).unwrap_or_default();
    let dacl: &str = dacl.split("S:").next().unwrap_or_default();

    dacl.split('(')
        .filter_map(|ace| ace.strip_suffix(')'))
        .filter_map(|ace| ace.rsplit(';').next())
        .map(str::to_owned)
        .collect()
} // End of fn dacl_sids.

#[test]
fn file_ops_restore_round_trip_is_bit_exact() {
    let Some(sandbox) = sandbox("cleaning-round-trip") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let sid: String = current_user_sid().unwrap();
    std::fs::create_dir(sandbox.check(Path::new("home")).unwrap()).unwrap();
    let original: PathBuf = sandbox.check(Path::new(r"home\report.txt")).unwrap();
    let hash_before: Vec<u8> = build_rich_file(&ops, &original, &sid);

    let before: CapturedMetadata = ops.capture(&original).unwrap();
    let attributes = before.identity.attributes;
    assert!(attributes.contains(FileAttributes::READONLY));
    assert!(attributes.contains(FileAttributes::ARCHIVE));
    assert_eq!(
        before.streams,
        vec![StreamInfo {
            name: ":Zone.Identifier:$DATA".into(),
            size: ZONE_IDENTIFIER.len() as u64,
        }]
    );
    let sddl_before: &str = before.sddl.as_deref().unwrap();
    assert!(sddl_before.contains("D:P"), "{sddl_before}");
    assert!(
        sddl_before.contains(&format!("(A;;FA;;;{sid})")),
        "{sddl_before}"
    );

    let store: PathBuf = sandbox
        .check(Path::new(r"volume\.candor-quarantine\session-1"))
        .unwrap();
    ops.create_private_dir(&store).unwrap();
    let store_metadata: CapturedMetadata = ops.capture(&store).unwrap();
    let store_sddl: &str = store_metadata.sddl.as_deref().unwrap();
    assert!(store_sddl.contains("D:P"), "{store_sddl}");
    let mut store_sids: Vec<String> = dacl_sids(store_sddl);
    store_sids.sort();
    let mut expected_sids: Vec<String> = vec![sid.clone(), "SY".to_owned()];
    expected_sids.sort();
    assert_eq!(store_sids, expected_sids, "{store_sddl}");
    assert!(
        store_metadata
            .identity
            .attributes
            .contains(FileAttributes::HIDDEN)
    );

    let parked: PathBuf = store.join("item-1");
    ops.rename_same_volume(&original, &parked).unwrap();
    assert!(!original.exists());
    assert!(parked.exists());
    ops.rename_same_volume(&parked, &original).unwrap();
    let applied: MetadataApplied = ops.apply_metadata(&original, &before).unwrap();

    let after: CapturedMetadata = ops.capture(&original).unwrap();
    assert!(applied.times && applied.attributes && applied.dacl);
    assert_eq!(after.identity.key, before.identity.key);
    assert_eq!(after.identity.times, before.identity.times);
    assert_eq!(after.identity.attributes, before.identity.attributes);
    assert_eq!(after.streams, before.streams);
    assert_eq!(after.sddl, before.sddl);
    assert_eq!(sha256_of(&original), hash_before);
    println!(
        "MEASURE round trip identical: sha256, times, attributes {:#x}, {} stream(s), sddl {} chars, owner applied {}",
        after.identity.attributes.0,
        after.streams.len(),
        sddl_before.len(),
        applied.owner
    );

    clear_read_only(&original);
} // End of fn file_ops_restore_round_trip_is_bit_exact.

#[test]
fn file_ops_rename_refuses_an_existing_target() {
    let Some(sandbox) = sandbox("cleaning-rename-existing") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let first: PathBuf = sandbox.check(Path::new("a.txt")).unwrap();
    let second: PathBuf = sandbox.check(Path::new("b.txt")).unwrap();
    std::fs::write(&first, b"a").unwrap();
    std::fs::write(&second, b"b").unwrap();

    let refused = ops.rename_same_volume(&first, &second).unwrap_err();

    assert_eq!(refused.operation(), candor_os::OsOperation::MoveFile);
    assert_eq!(std::fs::read(&first).unwrap(), b"a");
    assert_eq!(std::fs::read(&second).unwrap(), b"b");
} // End of fn file_ops_rename_refuses_an_existing_target.

#[test]
fn file_ops_rename_across_volumes_is_refused() {
    let Some(sandbox) = sandbox("cleaning-rename-cross") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let source: PathBuf = sandbox.check(Path::new("stay.txt")).unwrap();
    std::fs::write(&source, b"stay").unwrap();
    let source_volume = WindowsFileIdentity::new()
        .identify(&source)
        .unwrap()
        .key
        .volume;
    let volumes: Vec<VolumeInfo> = list_volumes().unwrap();
    // A different volume serial, never the system volume, and a drive-letter root only.
    let other_root: Option<PathBuf> = volumes
        .iter()
        .filter(|volume| {
            let is_other = volume.serial.is_some_and(|serial| serial != source_volume);

            is_other && !volume.is_system && volume.media == candor_os::MediaKind::Fixed
        })
        .flat_map(|volume| volume.mount_points.iter())
        .find(|root| root.parent().is_none())
        .cloned();
    let Some(other_root) = other_root else {
        println!(
            "skipped file_ops_rename_across_volumes_is_refused: no second fixed, non-system volume"
        );
        return;
    };
    let target: PathBuf = other_root.join("candor-cross-volume-probe-never-created.txt");

    let refused = ops.rename_same_volume(&source, &target).unwrap_err();

    assert_eq!(refused.kind(), OsErrorKind::Unsupported);
    assert!(source.exists());
    assert!(!target.exists());
} // End of fn file_ops_rename_across_volumes_is_refused.

#[test]
fn file_ops_copy_new_keeps_streams_and_refuses_an_existing_target() {
    let Some(sandbox) = sandbox("cleaning-copy-new") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let source: PathBuf = sandbox.check(Path::new("source.txt")).unwrap();
    let copy: PathBuf = sandbox.check(Path::new("copy.txt")).unwrap();
    std::fs::write(&source, b"content").unwrap();
    let mut stream = source.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    std::fs::write(PathBuf::from(stream), ZONE_IDENTIFIER).unwrap();

    ops.copy_new(&source, &copy).unwrap();
    let refused = ops.copy_new(&source, &copy);

    assert_eq!(sha256_of(&copy), sha256_of(&source));
    assert_eq!(
        ops.capture(&copy).unwrap().streams,
        ops.capture(&source).unwrap().streams
    );
    assert_eq!(
        refused.unwrap_err().operation(),
        candor_os::OsOperation::CopyFile
    );
} // End of fn file_ops_copy_new_keeps_streams_and_refuses_an_existing_target.

#[test]
fn file_ops_private_dir_makes_missing_parents_private_and_reuses_the_store() {
    let Some(sandbox) = sandbox("cleaning-private-parents") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let sid: String = current_user_sid().unwrap();
    let parent: PathBuf = sandbox.path().join(r"volume\.candor-quarantine");
    let store: PathBuf = parent.join("session-1");

    ops.create_private_dir(&store).unwrap();
    ops.create_private_dir(&store).unwrap();

    for folder in [sandbox.path().join("volume"), parent] {
        let captured: CapturedMetadata = ops.capture(&folder).unwrap();
        let sddl: &str = captured.sddl.as_deref().unwrap();
        let mut sids: Vec<String> = dacl_sids(sddl);
        sids.sort();
        let mut expected: Vec<String> = vec![sid.clone(), "SY".to_owned()];
        expected.sort();

        assert!(sddl.contains("D:P"), "{sddl}");
        assert_eq!(sids, expected, "{sddl}");
    } // End of for folder.
} // End of fn file_ops_private_dir_makes_missing_parents_private_and_reuses_the_store.

#[test]
fn file_ops_private_dir_refuses_a_junction_on_its_path() {
    let Some(sandbox) = sandbox("cleaning-private-junction") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    std::fs::create_dir(sandbox.check(Path::new("elsewhere")).unwrap()).unwrap();
    create_junction(&sandbox, "planted", "elsewhere").unwrap();
    let through_parent: PathBuf = sandbox.path().join(r"planted\.candor-quarantine\session-1");
    let as_store: PathBuf = sandbox.path().join("planted");

    let refused_parent = ops.create_private_dir(&through_parent).unwrap_err();
    let refused_store = ops.create_private_dir(&as_store).unwrap_err();

    assert_eq!(refused_parent.kind(), OsErrorKind::ReparseNotFollowed);
    assert_eq!(refused_store.kind(), OsErrorKind::ReparseNotFollowed);
    assert_eq!(
        std::fs::read_dir(sandbox.path().join("elsewhere"))
            .unwrap()
            .count(),
        0
    );
} // End of fn file_ops_private_dir_refuses_a_junction_on_its_path.

#[test]
fn file_ops_private_dir_refuses_a_file_in_its_place() {
    let Some(sandbox) = sandbox("cleaning-private-file") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let file: PathBuf = sandbox.check(Path::new("store")).unwrap();
    std::fs::write(&file, b"kept").unwrap();

    let refused = ops.create_private_dir(&file.join("session-1"));

    assert!(refused.is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"kept");
} // End of fn file_ops_private_dir_refuses_a_file_in_its_place.

#[test]
fn file_ops_delete_permanently_removes_the_junction_not_its_target() {
    let Some(sandbox) = sandbox("cleaning-delete-link") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    std::fs::create_dir(sandbox.check(Path::new("target")).unwrap()).unwrap();
    let kept: PathBuf = sandbox.check(Path::new(r"target\kept.txt")).unwrap();
    std::fs::write(&kept, b"kept").unwrap();
    let link: PathBuf = create_junction(&sandbox, "link", "target").unwrap();
    let read_only: PathBuf = sandbox.check(Path::new("read-only.txt")).unwrap();
    std::fs::write(&read_only, b"x").unwrap();
    let mut permissions = std::fs::metadata(&read_only).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&read_only, permissions).unwrap();

    ops.delete_permanently(&link).unwrap();
    ops.delete_permanently(&read_only).unwrap();

    assert!(std::fs::symlink_metadata(&link).is_err());
    assert_eq!(std::fs::read(&kept).unwrap(), b"kept");
    assert!(!read_only.exists());
} // End of fn file_ops_delete_permanently_removes_the_junction_not_its_target.

#[test]
fn file_ops_delete_permanently_refuses_a_non_empty_folder() {
    let Some(sandbox) = sandbox("cleaning-delete-folder") else {
        return;
    };
    let ops = WindowsFileOperations::new();
    let folder: PathBuf = sandbox.check(Path::new("full")).unwrap();
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("inside.txt"), b"x").unwrap();

    let refused = ops.delete_permanently(&folder);

    assert!(refused.is_err());
    assert!(folder.join("inside.txt").exists());
} // End of fn file_ops_delete_permanently_refuses_a_non_empty_folder.

#[test]
fn identity_of_a_junction_is_the_link_itself() {
    let Some(sandbox) = sandbox("cleaning-identity-junction") else {
        return;
    };
    let identity = WindowsFileIdentity::new();
    std::fs::create_dir(sandbox.check(Path::new("real")).unwrap()).unwrap();
    let link: PathBuf = create_junction(&sandbox, "jlink", "real").unwrap();
    let real: PathBuf = sandbox.check(Path::new("real")).unwrap();

    let link_info = identity.identify(&link).unwrap();
    let real_info = identity.identify(&real).unwrap();

    assert_eq!(
        link_info.reparse_tag,
        Some(ReparseTag(ReparseTag::MOUNT_POINT))
    );
    assert!(link_info.attributes.is_reparse_point());
    assert_ne!(link_info.key, real_info.key);
    assert_eq!(
        link_info.final_path.file_name(),
        Some(std::ffi::OsStr::new("jlink"))
    );
    assert_eq!(real_info.reparse_tag, None);
} // End of fn identity_of_a_junction_is_the_link_itself.

#[test]
fn identity_resolves_a_parent_junction_in_the_final_path() {
    let Some(sandbox) = sandbox("cleaning-identity-parent") else {
        return;
    };
    let identity = WindowsFileIdentity::new();
    std::fs::create_dir(sandbox.check(Path::new("real")).unwrap()).unwrap();
    std::fs::write(sandbox.check(Path::new(r"real\f.txt")).unwrap(), b"f").unwrap();
    let link: PathBuf = create_junction(&sandbox, "via", "real").unwrap();

    let info = identity.identify(&link.join("f.txt")).unwrap();
    let final_text: String = info.final_path.to_string_lossy().into_owned();

    assert!(final_text.ends_with(r"\real\f.txt"), "{final_text}");
} // End of fn identity_resolves_a_parent_junction_in_the_final_path.

#[test]
fn identity_counts_hard_links_and_reads_sizes() {
    let Some(sandbox) = sandbox("cleaning-identity-links") else {
        return;
    };
    let identity = WindowsFileIdentity::new();
    let file: PathBuf = sandbox.check(Path::new("one.bin")).unwrap();
    std::fs::write(&file, vec![7_u8; 5_000]).unwrap();
    create_hard_link(&sandbox, "two.bin", "one.bin").unwrap();

    let first = identity.identify(&file).unwrap();
    let second = identity
        .identify(&sandbox.check(Path::new("two.bin")).unwrap())
        .unwrap();

    assert_eq!(first.link_count, 2);
    assert_eq!(first.key, second.key);
    assert_eq!(first.logical_size, 5_000);
    assert!(first.allocated_size.is_some_and(|bytes| bytes >= 5_000));
} // End of fn identity_counts_hard_links_and_reads_sizes.

#[test]
fn identity_does_not_change_the_last_access_time() {
    let Some(sandbox) = sandbox("cleaning-identity-access") else {
        return;
    };
    let identity = WindowsFileIdentity::new();
    let file: PathBuf = sandbox.check(Path::new("a.txt")).unwrap();
    std::fs::write(&file, b"a").unwrap();
    File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_times(FileTimes::new().set_accessed(at(5)))
        .unwrap();

    let first = identity.identify(&file).unwrap();
    let second = identity.identify(&file).unwrap();

    assert_eq!(first.times, second.times);
} // End of fn identity_does_not_change_the_last_access_time.

#[test]
fn identity_of_a_missing_path_is_not_found() {
    let Some(sandbox) = sandbox("cleaning-identity-missing") else {
        return;
    };
    let missing: PathBuf = sandbox.check(Path::new("missing.txt")).unwrap();

    let error = WindowsFileIdentity::new().identify(&missing).unwrap_err();

    assert_eq!(error.kind(), OsErrorKind::NotFound);
} // End of fn identity_of_a_missing_path_is_not_found.
