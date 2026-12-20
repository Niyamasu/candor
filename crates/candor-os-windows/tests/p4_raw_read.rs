//! Phase 4 tests of the Windows recovery parts on sandbox files under `CANDOR_TEST_ROOT`:
//! image reads, the standard-user refusal of a raw volume, volume identity, never-overwriting
//! recovered files, the Recycle Bin listing of a sandbox drive tree, and the write-access source
//! check of the raw-read modules. Nothing here runs elevated, touches C: or reads real user
//! data; the real Recycle Bin, raw volume reads and VHDX attach are `#[ignore]` VM-job tests
//! (`CANDOR_VM_TESTS=1`).

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use candor_os::{
    BlockError, BlockSource, CancelToken, OsErrorKind, OsOperation, RawVolumeReader,
    RecoveredFileWriter, RecycleBinListing, RecycleBinReader, RecycleDataKind, RecycleFolderAccess,
    VolumeIdentityProbe, VolumeRelation, WideText,
};
use candor_os_windows::image_file::WindowsRawVolumeReader;
use candor_os_windows::recovered_files::WindowsRecoveredFiles;
use candor_os_windows::recycle_listing::{WindowsRecycleBinReader, list_drive};
use candor_os_windows::volume_identity::WindowsVolumeIdentity;
use candor_testkit::{Sandbox, SandboxError};

/// The write access constants the raw-read modules must never name.
const WRITE_ACCESS_NAMES: [&str; 3] = ["GENERIC_WRITE", "FILE_GENERIC_WRITE", "GENERIC_ALL"];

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
}

#[cfg(test)]
fn vm_tests_enabled() -> bool {
    std::env::var_os("CANDOR_VM_TESTS").is_some_and(|value| value == "1")
}

/// The write access names `source` contains (the CI gate's rule).
#[cfg(test)]
fn write_access_names_in(source: &str) -> Vec<&'static str> {
    WRITE_ACCESS_NAMES
        .into_iter()
        .filter(|name| source.contains(name))
        .collect()
}

#[test]
fn raw_read_modules_never_name_a_write_access_right() {
    let raw_volume = include_str!("../src/raw_volume.rs");
    let image_file = include_str!("../src/image_file.rs");

    assert_eq!(write_access_names_in(raw_volume), Vec::<&str>::new());
    assert_eq!(write_access_names_in(image_file), Vec::<&str>::new());
}

#[test]
fn the_write_access_check_catches_a_planted_name() {
    let planted = "let access = GENERIC_READ.0 | GENERIC_WRITE.0;";
    let planted_all = "CreateFileW(path, GENERIC_ALL.0, ...)";
    let planted_file = "FILE_GENERIC_WRITE";

    assert_eq!(write_access_names_in(planted), vec!["GENERIC_WRITE"]);
    assert_eq!(write_access_names_in(planted_all), vec!["GENERIC_ALL"]);
    assert_eq!(
        write_access_names_in(planted_file),
        vec!["GENERIC_WRITE", "FILE_GENERIC_WRITE"]
    );
}

#[test]
fn an_image_file_is_read_byte_exact_and_reads_past_the_end_are_refused() {
    let Some(sandbox) = sandbox("p4-raw-read-image") else {
        return;
    };
    let image: PathBuf = sandbox.path().join("disk.img");
    let bytes: Vec<u8> = (0..100_000_u32).map(|index| (index % 239) as u8).collect();
    std::fs::write(&image, &bytes).unwrap();

    let mut source = WindowsRawVolumeReader::new().open_image(&image).unwrap();
    let mut middle = vec![0_u8; 1000];
    let mut tail = vec![0_u8; 10];
    let mut past = vec![0_u8; 11];

    assert_eq!(source.total_bytes(), 100_000);
    assert_eq!(source.sector_size(), 1);
    source.read_at(12_345, &mut middle).unwrap();
    source.read_at(99_990, &mut tail).unwrap();
    assert_eq!(middle, bytes[12_345..13_345]);
    assert_eq!(tail, bytes[99_990..]);
    assert!(matches!(
        source.read_at(99_990, &mut past),
        Err(BlockError::OutOfRange { .. })
    ));
    assert!(matches!(
        source.read_at(u64::MAX, &mut tail),
        Err(BlockError::OutOfRange { .. })
    ));
    drop(source);
    assert_eq!(std::fs::read(&image).unwrap(), bytes);
}

#[test]
fn a_folder_is_not_an_image() {
    let Some(sandbox) = sandbox("p4-raw-read-folder") else {
        return;
    };
    let refused = WindowsRawVolumeReader::new().open_image(sandbox.path());

    let error = refused.err().unwrap();
    assert_eq!(error.operation(), OsOperation::ReadDiskImage);
}

#[test]
fn opening_the_sandbox_volume_raw_as_a_standard_user_needs_elevation() {
    let Some(sandbox) = sandbox("p4-raw-read-volume") else {
        return;
    };
    if candor_os_windows::token::is_elevated().unwrap_or(true) {
        eprintln!("skipped: this process is elevated (the refusal is a standard-user check)");
        return;
    }
    let canonical = std::fs::canonicalize(sandbox.path()).unwrap();
    let text = canonical.to_string_lossy().into_owned();
    let ordinary = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let letter = ordinary.chars().next().unwrap();
    assert_ne!(
        letter.to_ascii_uppercase(),
        'C',
        "the sandbox must not be on C:"
    );
    let device = WideText::from_str_units(&format!(r"\\.\{letter}:"));

    let refused = WindowsRawVolumeReader::new().open_volume(&device);

    let error = refused.err().unwrap();
    assert_eq!(error.kind(), OsErrorKind::NeedsElevation);
    assert_eq!(error.operation(), OsOperation::ReadRawVolume);
}

#[test]
fn two_sandbox_paths_are_on_the_same_volume() {
    let Some(sandbox) = sandbox("p4-raw-read-identity") else {
        return;
    };
    let file: PathBuf = sandbox.path().join("a.txt");
    std::fs::write(&file, b"a").unwrap();
    let not_yet: PathBuf = sandbox.path().join("later").join("b.txt");
    let probe = WindowsVolumeIdentity::new();

    let first = probe.identify_path(&file).unwrap();
    let second = probe.identify_path(&not_yet).unwrap();

    assert_eq!(first.relation_to(&second), VolumeRelation::SameVolume);
    assert!(!first.disk_numbers.is_empty());
    let again = probe.identify_volume(&first.volume_guid_path).unwrap();
    assert_eq!(first.relation_to(&again), VolumeRelation::SameVolume);
}

#[test]
fn recovered_files_never_overwrite_and_write_new_files_completely() {
    let Some(sandbox) = sandbox("p4-raw-read-recovered") else {
        return;
    };
    let writer = WindowsRecoveredFiles::new();
    let folder: PathBuf = sandbox.path().join("restored").join("deep");
    let existing: PathBuf = sandbox.path().join("kept.bin");
    std::fs::write(&existing, b"original").unwrap();

    let refused = writer.create_new(&existing);

    assert!(refused.is_err());
    assert_eq!(std::fs::read(&existing).unwrap(), b"original");
    assert!(writer.exists(&existing).unwrap());

    writer.ensure_directory(&folder).unwrap();
    let new_file = folder.join("new.bin");
    assert!(!writer.exists(&new_file).unwrap());
    let mut sink = writer.create_new(&new_file).unwrap();
    sink.write_all(b"recovered ").unwrap();
    sink.write_all(b"bytes").unwrap();
    sink.finish().unwrap();
    assert_eq!(std::fs::read(&new_file).unwrap(), b"recovered bytes");
    assert!(writer.create_new(&new_file).is_err());
    assert_eq!(std::fs::read(&new_file).unwrap(), b"recovered bytes");
}

/// A `$I` version 2 record.
#[cfg(test)]
fn info_v2(path: &str, deleted_at: u64) -> Vec<u8> {
    let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2_u64.to_le_bytes());
    bytes.extend_from_slice(&42_u64.to_le_bytes());
    bytes.extend_from_slice(&deleted_at.to_le_bytes());
    bytes.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Builds `<root>\$Recycle.Bin` with the user's folder, another user's folder and records.
#[cfg(test)]
fn build_bin(root: &Path, sid: &str) {
    let own = root.join("$Recycle.Bin").join(sid);
    let other = root.join("$Recycle.Bin").join("S-1-5-21-1-2-3-9999");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(own.join("$IAAAAAA.txt"), info_v2(r"D:\docs\a.txt", 5)).unwrap();
    std::fs::write(own.join("$RAAAAAA.txt"), b"content").unwrap();
    std::fs::write(own.join("$IBBBBBB"), info_v2(r"D:\docs\folder", 6)).unwrap();
    std::fs::create_dir(own.join("$RBBBBBB")).unwrap();
    std::fs::write(own.join("$ICCCCCC.doc"), info_v2(r"D:\docs\orphan.doc", 7)).unwrap();
    std::fs::write(own.join("$IDDDDDD.bin"), vec![0_u8; 70_000]).unwrap();
    std::fs::write(own.join("desktop.ini"), b"[.ShellClassInfo]").unwrap();
    std::fs::write(other.join("$IEEEEEE.txt"), info_v2(r"D:\other.txt", 8)).unwrap();
}

#[test]
fn a_sandbox_bin_lists_own_records_partners_and_protected_folders() {
    let Some(sandbox) = sandbox("p4-raw-read-recycle") else {
        return;
    };
    let sid = "S-1-5-21-1-2-3-1001";
    build_bin(sandbox.path(), sid);
    let mut listing = RecycleBinListing::default();

    list_drive(
        sandbox.path(),
        OsStr::new(sid),
        &CancelToken::new(),
        &mut listing,
    )
    .unwrap();

    let mut folders: Vec<(String, bool, RecycleFolderAccess)> = listing
        .folders
        .iter()
        .map(|folder| {
            (
                folder.sid.to_string_lossy(),
                folder.is_current_user,
                folder.access,
            )
        })
        .collect();
    folders.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        folders,
        vec![
            (sid.to_owned(), true, RecycleFolderAccess::Readable),
            (
                "S-1-5-21-1-2-3-9999".to_owned(),
                false,
                RecycleFolderAccess::NeedsElevation
            ),
        ]
    );
    let mut entries: Vec<(String, Option<RecycleDataKind>)> = listing
        .entries
        .iter()
        .map(|entry| {
            (
                entry
                    .info_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                entry.data_kind,
            )
        })
        .collect();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        entries,
        vec![
            ("$IAAAAAA.txt".to_owned(), Some(RecycleDataKind::File)),
            ("$IBBBBBB".to_owned(), Some(RecycleDataKind::Directory)),
            ("$ICCCCCC.doc".to_owned(), None),
        ]
    );
    let first = listing
        .entries
        .iter()
        .find(|entry| entry.info_path.ends_with("$IAAAAAA.txt"))
        .unwrap();
    assert_eq!(first.info_bytes, info_v2(r"D:\docs\a.txt", 5));
    assert!(first.data_path.as_ref().unwrap().ends_with("$RAAAAAA.txt"));
    assert_eq!(listing.issues.len(), 1, "the oversized record is reported");
    assert_eq!(listing.issues[0].kind(), OsErrorKind::InvalidData);
    assert!(
        !listing
            .entries
            .iter()
            .any(|entry| entry.info_path.to_string_lossy().contains("9999")),
        "another user's records are never read"
    );
}

#[test]
fn a_drive_without_a_bin_lists_nothing_and_cancellation_stops() {
    let Some(sandbox) = sandbox("p4-raw-read-recycle-empty") else {
        return;
    };
    let mut listing = RecycleBinListing::default();
    list_drive(
        sandbox.path(),
        OsStr::new("S-1-5-21-0"),
        &CancelToken::new(),
        &mut listing,
    )
    .unwrap();
    assert!(listing.folders.is_empty() && listing.entries.is_empty());

    build_bin(sandbox.path(), "S-1-5-21-0");
    let cancel = CancelToken::new();
    cancel.cancel();
    let stopped = list_drive(
        sandbox.path(),
        OsStr::new("S-1-5-21-0"),
        &cancel,
        &mut listing,
    );
    assert!(stopped.err().unwrap().is_cancelled());
}

#[test]
fn undelete_refuses_a_record_that_no_longer_matches() {
    let Some(sandbox) = sandbox("p4-raw-read-undelete-guard") else {
        return;
    };
    let sid = "S-1-5-21-1-2-3-1001";
    build_bin(sandbox.path(), sid);
    let mut listing = RecycleBinListing::default();
    list_drive(
        sandbox.path(),
        OsStr::new(sid),
        &CancelToken::new(),
        &mut listing,
    )
    .unwrap();
    let entry = listing
        .entries
        .iter()
        .find(|entry| entry.info_path.ends_with("$IAAAAAA.txt"))
        .unwrap();

    // Wrong deletion time: refused before the shell is asked.
    let wrong_time = WindowsRecycleBinReader::new().undelete(
        entry,
        Path::new(r"D:\docs\a.txt"),
        candor_os::FileTime(6),
    );
    assert_eq!(wrong_time.err().unwrap().kind(), OsErrorKind::NotFound);

    // The original name is taken: refused, nothing replaced.
    let taken = sandbox.path().join("taken.txt");
    std::fs::write(&taken, b"mine").unwrap();
    let mut moved = entry.clone();
    let record = info_v2(&taken.to_string_lossy(), 5);
    std::fs::write(&moved.info_path, &record).unwrap();
    moved.info_bytes = record;
    let refused = WindowsRecycleBinReader::new().undelete(&moved, &taken, candor_os::FileTime(5));
    assert_eq!(refused.err().unwrap().code(), Some(80));
    assert_eq!(std::fs::read(&taken).unwrap(), b"mine");
    assert!(
        sandbox
            .path()
            .join("$Recycle.Bin")
            .join(sid)
            .join("$RAAAAAA.txt")
            .exists()
    );
}

#[test]
#[ignore = "VM job: lists the real Recycle Bin of every fixed drive (CANDOR_VM_TESTS=1)"]
fn vm_lists_the_real_recycle_bin() {
    if !vm_tests_enabled() {
        return;
    }
    let listing = WindowsRecycleBinReader::new()
        .list(&CancelToken::new())
        .unwrap();
    assert!(listing.folders.iter().any(|folder| folder.is_current_user));
}

#[test]
#[ignore = "VM job: restores a file the job deleted to the real Recycle Bin (CANDOR_VM_TESTS=1)"]
fn vm_undeletes_a_recycled_file() {
    if !vm_tests_enabled() {
        return;
    }
    let listing = WindowsRecycleBinReader::new()
        .list(&CancelToken::new())
        .unwrap();
    let marker = std::env::var("CANDOR_VM_RECYCLED_PATH").unwrap();
    let needle: Vec<u8> = marker.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let entry = listing
        .entries
        .iter()
        .find(|entry| {
            entry
                .info_bytes
                .windows(needle.len())
                .any(|window| window == needle.as_slice())
        })
        .unwrap();
    let deleted_at = candor_os::FileTime(u64::from_le_bytes(
        entry.info_bytes[16..24].try_into().unwrap(),
    ));
    WindowsRecycleBinReader::new()
        .undelete(entry, Path::new(&marker), deleted_at)
        .unwrap();
    assert!(Path::new(&marker).exists());
}

#[test]
#[ignore = "VM job: reads the first sectors of a test volume as administrator (CANDOR_VM_TESTS=1)"]
fn vm_reads_a_raw_volume() {
    if !vm_tests_enabled() {
        return;
    }
    let volume = std::env::var("CANDOR_VM_VOLUME").unwrap();
    let mut source = WindowsRawVolumeReader::new()
        .open_volume(&WideText::from_str_units(&volume))
        .unwrap();
    let mut sector = vec![0_u8; source.sector_size() as usize];
    source.read_at(0, &mut sector).unwrap();
    assert!(source.total_bytes() > 0);
}

#[test]
#[ignore = "VM job: attaches a test VHDX read-only without a drive letter (CANDOR_VM_TESTS=1)"]
fn vm_attaches_a_vhdx_read_only() {
    if !vm_tests_enabled() {
        return;
    }
    let image = PathBuf::from(std::env::var("CANDOR_VM_VHDX").unwrap());
    let before = std::fs::metadata(&image).unwrap().modified().unwrap();
    let attached = candor_os_windows::virtual_disk::attach_read_only(&image).unwrap();
    let mut source = candor_os_windows::raw_volume::open_volume(attached.physical_path()).unwrap();
    let mut sector = vec![0_u8; source.sector_size() as usize];
    source.read_at(0, &mut sector).unwrap();
    drop(source);
    drop(attached);
    assert_eq!(
        std::fs::metadata(&image).unwrap().modified().unwrap(),
        before
    );
}
