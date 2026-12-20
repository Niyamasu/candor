//! Part G on the real OS, sandbox files only (under `CANDOR_TEST_ROOT`): the secure overwrite
//! changes a plain file's content and keeps its size, and refuses links, junction-reached
//! paths, hard-linked and held-open files, relative paths and a cancelled token, leaving their
//! content as it was. The page launcher is driven with a recording locator and starter, so no
//! browser starts; the `App Paths` locator only reads the registry. Clearing the real recent
//! lists, starting a real browser and overwriting on a VHDX hard disk are VM-job items.

#![forbid(unsafe_code)]
#![cfg(windows)]
#![expect(
    clippy::expect_used,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use candor_os::privacy::clear_data_url;
use candor_os::{
    Browser, BrowserPageLauncher, CancelToken, OsError, OsErrorKind, OsOperation, OsTarget,
    SecureOverwriter,
};
use candor_os_windows::privacy::{
    AppPathsLocator, BrowserLocator, ProgramStarter, WindowsBrowserPageLauncher,
    WindowsSecureOverwriter,
};
use candor_testkit::Sandbox;
use candor_testkit::windows_fixtures::{
    compress_ntfs, create_hard_link, create_junction, make_sparse,
};

/// `ERROR_PRIVILEGE_NOT_HELD`: symbolic links need Developer Mode or admin.
const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

/// The bytes of every test file: not a multiple of the overwrite chunk.
const CONTENT_SIZE: usize = 1024 * 1024 + 4099;

fn patterned(size: usize) -> Vec<u8> {
    (0..size).map(|index| (index % 251 + 1) as u8).collect()
}

fn file_with_content(sandbox: &Sandbox, relative: &str) -> PathBuf {
    let path: PathBuf = sandbox.path().join(relative);

    std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
    std::fs::write(&path, patterned(CONTENT_SIZE)).expect("content");
    path
}

fn assert_untouched(path: &Path) {
    let content: Vec<u8> = std::fs::read(path).expect("read back");

    assert_eq!(content, patterned(CONTENT_SIZE), "{path:?} changed");
}

fn overwrite(path: &Path) -> Result<u64, OsError> {
    WindowsSecureOverwriter
        .overwrite(path, &CancelToken::new())
        .map(|report| report.bytes_written)
}

fn kind_of(result: Result<u64, OsError>) -> OsErrorKind {
    result.expect_err("refused").kind()
}

#[test]
fn p5_privacy_os_overwrite_changes_content_and_keeps_size() {
    let sandbox = Sandbox::new("p5privacy-os-plain").expect("sandbox");
    let file = file_with_content(&sandbox, "plain.bin");

    let written: u64 = overwrite(&file).expect("overwritten");
    let content: Vec<u8> = std::fs::read(&file).expect("read back");

    assert_eq!(written, CONTENT_SIZE as u64);
    assert_eq!(content.len(), CONTENT_SIZE, "size kept");
    assert!(content.iter().all(|byte| *byte == 0), "content replaced");
}

#[test]
fn p5_privacy_os_overwrite_of_an_empty_file_writes_nothing() {
    let sandbox = Sandbox::new("p5privacy-os-empty").expect("sandbox");
    let file: PathBuf = sandbox.path().join("empty.bin");
    std::fs::write(&file, b"").expect("empty file");

    assert_eq!(overwrite(&file).expect("overwritten"), 0);
    assert_eq!(std::fs::metadata(&file).expect("metadata").len(), 0);
}

#[test]
fn p5_privacy_os_overwrite_refuses_a_junction_and_a_path_through_it() {
    let sandbox = Sandbox::new("p5privacy-os-junction").expect("sandbox");
    let file = file_with_content(&sandbox, "real\\a.bin");
    let link = create_junction(
        &sandbox,
        sandbox.path().join("link"),
        sandbox.path().join("real"),
    )
    .expect("junction");

    let on_junction = overwrite(&link);
    let through_junction = overwrite(&link.join("a.bin"));

    assert_eq!(kind_of(on_junction), OsErrorKind::ReparseNotFollowed);
    assert_eq!(kind_of(through_junction), OsErrorKind::ReparseNotFollowed);
    assert_untouched(&file);
}

#[test]
fn p5_privacy_os_overwrite_refuses_a_file_symlink() {
    let sandbox = Sandbox::new("p5privacy-os-symlink").expect("sandbox");
    let target = file_with_content(&sandbox, "target.bin");
    let link: PathBuf = sandbox.path().join("link.bin");

    match std::os::windows::fs::symlink_file(&target, &link) {
        Ok(()) => {
            assert_eq!(kind_of(overwrite(&link)), OsErrorKind::ReparseNotFollowed);
            assert_untouched(&target);
        }
        Err(error) if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            println!("skipped: creating a file symlink needs Developer Mode or admin");
        }
        Err(error) => panic!("symlink: {error}"),
    }
}

#[test]
fn p5_privacy_os_overwrite_refuses_hard_linked_and_held_open_files() {
    let sandbox = Sandbox::new("p5privacy-os-links").expect("sandbox");
    let linked = file_with_content(&sandbox, "linked.bin");
    create_hard_link(&sandbox, sandbox.path().join("second.bin"), &linked).expect("hard link");
    let held = file_with_content(&sandbox, "held.bin");
    let holder = File::open(&held).expect("held open");

    let linked_refusal = overwrite(&linked);
    let held_refusal = overwrite(&held);

    assert_eq!(kind_of(linked_refusal), OsErrorKind::Unsupported);
    assert_eq!(kind_of(held_refusal), OsErrorKind::SharingViolation);
    drop(holder);
    assert_untouched(&linked);
    assert_untouched(&held);
}

#[test]
fn p5_privacy_os_overwrite_refuses_compressed_and_sparse_files() {
    let sandbox = Sandbox::new("p5privacy-os-relocating").expect("sandbox");
    let compressed = file_with_content(&sandbox, "compressed.bin");
    compress_ntfs(&sandbox, "compressed.bin").expect("compress");
    let sparse = file_with_content(&sandbox, "sparse.bin");
    make_sparse(&sandbox, "sparse.bin", 0, 65_536).expect("sparse");
    let sparse_before: Vec<u8> = std::fs::read(&sparse).expect("sparse content");

    let compressed_refusal = overwrite(&compressed);
    let sparse_refusal = overwrite(&sparse);

    assert_eq!(kind_of(compressed_refusal), OsErrorKind::Unsupported);
    assert_eq!(kind_of(sparse_refusal), OsErrorKind::Unsupported);
    assert_untouched(&compressed);
    assert_eq!(std::fs::read(&sparse).expect("sparse after"), sparse_before);
}

#[test]
fn p5_privacy_os_overwrite_refuses_a_file_with_a_named_stream() {
    let sandbox = Sandbox::new("p5privacy-os-streams").expect("sandbox");
    let file = file_with_content(&sandbox, "streamed.bin");
    let mut stream_path: OsString = file.clone().into_os_string();
    stream_path.push(":extra");
    std::fs::write(&stream_path, b"named stream").expect("named stream");

    let refusal = overwrite(&file);

    assert_eq!(kind_of(refusal), OsErrorKind::Unsupported);
    assert_untouched(&file);
    assert_eq!(
        std::fs::read(&stream_path).expect("stream after"),
        b"named stream"
    );
}

#[test]
fn p5_privacy_os_overwrite_refuses_relative_paths_and_cancellation() {
    let sandbox = Sandbox::new("p5privacy-os-cancel").expect("sandbox");
    let file = file_with_content(&sandbox, "c.bin");
    let cancel = CancelToken::new();
    cancel.cancel();

    let cancelled = WindowsSecureOverwriter.overwrite(&file, &cancel);
    let relative = overwrite(Path::new("relative.bin"));

    assert!(cancelled.is_err_and(|error| error.is_cancelled()));
    assert_eq!(kind_of(relative), OsErrorKind::InvalidData);
    assert_untouched(&file);
}

/// One recorded start: the program and its arguments.
type Started = (PathBuf, Vec<OsString>);

/// Records every start instead of starting anything.
#[derive(Debug, Default, Clone)]
struct RecordingStarter {
    started: Arc<Mutex<Vec<Started>>>,
}

impl ProgramStarter for RecordingStarter {
    fn start(&self, program: &Path, args: &[OsString]) -> Result<(), OsError> {
        self.started
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((program.to_path_buf(), args.to_vec()));
        Ok(())
    }
}

/// Knows one installed browser at a made-up path.
#[derive(Debug, Clone, Copy)]
struct OneBrowser(Browser);

impl BrowserLocator for OneBrowser {
    fn locate(&self, browser: Browser) -> Result<PathBuf, OsError> {
        if browser == self.0 {
            Ok(PathBuf::from("X:\\Browsers\\browser.exe"))
        } else {
            Err(OsError::new(
                OsOperation::OpenBrowserPage,
                OsTarget::System,
                OsErrorKind::NotFound,
            ))
        }
    }
}

#[test]
fn p5_privacy_os_launcher_passes_only_the_clear_data_page() {
    let starter = RecordingStarter::default();
    let launcher = WindowsBrowserPageLauncher::with_parts(
        Box::new(OneBrowser(Browser::Edge)),
        Box::new(starter.clone()),
    );

    launcher
        .open_clear_data_page(Browser::Edge)
        .expect("page opens");
    let missing = launcher.open_clear_data_page(Browser::Firefox);
    let started = starter
        .started
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();

    assert!(missing.is_err_and(|error| error.kind() == OsErrorKind::NotFound));
    assert_eq!(
        started,
        vec![(
            PathBuf::from("X:\\Browsers\\browser.exe"),
            vec![OsString::from(clear_data_url(Browser::Edge))]
        )]
    );
}

#[test]
fn p5_privacy_os_app_paths_lookup_is_read_only_and_well_formed() {
    for browser in [Browser::Chrome, Browser::Edge, Browser::Firefox] {
        match AppPathsLocator.locate(browser) {
            Ok(program) => {
                assert!(program.is_absolute(), "{program:?}");
                assert!(program.is_file(), "{program:?}");
            }
            Err(error) => assert_eq!(error.kind(), OsErrorKind::NotFound, "{error:?}"),
        }
    }
}
