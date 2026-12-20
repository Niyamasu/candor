//! Portable or installed data folder (PLAN.md "Distribution"): `portable.marker` beside the
//! executable moves settings, logs, history and the audit log to `<exe dir>\data`; without it
//! they live in `%LOCALAPPDATA%\Candor`. Every path is inside a `candor_testkit::Sandbox`
//! under `CANDOR_TEST_ROOT`; nothing touches the real profile.

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    reason = "test helpers: a failed fixture step fails the test"
)]

use std::path::{Path, PathBuf};

use candor_core::data_location::{
    DataLocation, DataLocationError, PORTABLE_MARKER, has_portable_marker, locate_data_location,
    portable_marker_path, resolve_data_location,
};
use candor_testkit::Sandbox;

/// A sandbox with an `app` folder (the executable's folder) and a `Local` folder (the
/// stand-in for `%LOCALAPPDATA%`).
struct Layout {
    sandbox: Sandbox,
} // End of struct Layout.

impl Layout {
    fn new(name: &str) -> Self {
        let sandbox = Sandbox::new(name).unwrap();

        std::fs::create_dir(sandbox.path().join("app")).unwrap();
        std::fs::create_dir(sandbox.path().join("Local")).unwrap();
        Self { sandbox }
    } // End of fn new.

    fn app_dir(&self) -> PathBuf {
        self.sandbox.path().join("app")
    } // End of fn app_dir.

    fn exe(&self) -> PathBuf {
        self.app_dir().join("candor-gui.exe")
    } // End of fn exe.

    fn local(&self) -> PathBuf {
        self.sandbox.path().join("Local")
    } // End of fn local.

    fn add_marker(&self) {
        std::fs::write(portable_marker_path(&self.app_dir()), b"portable\n").unwrap();
    } // End of fn add_marker.

    /// Every entry under the sandbox, sorted, to prove that locating creates nothing.
    fn entries(&self) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = Vec::new();
        collect(self.sandbox.path(), &mut found);
        found.sort();
        found
    } // End of fn entries.
} // End of impl Layout.

fn collect(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path: PathBuf = entry.unwrap().path();

        if path.is_dir() {
            collect(&path, found);
        } // End of if is_dir.

        found.push(path);
    } // End of for entry.
} // End of fn collect.

/// Every data path a front end uses.
fn data_paths(location: &DataLocation) -> Vec<PathBuf> {
    vec![
        location.settings_file(),
        location.exclusions_file(),
        location.history_file(),
        location.audit_dir(),
        location.logs_dir(),
        location.plans_dir(),
        location.reports_dir(),
    ]
} // End of fn data_paths.

#[test]
fn marker_beside_exe_moves_every_data_path_to_the_data_folder() {
    let layout = Layout::new("p5-data-portable");
    layout.add_marker();

    let location = locate_data_location(&layout.exe(), Some(&layout.local())).unwrap();
    let expected: PathBuf = layout.app_dir().join("data");

    assert_eq!(location, DataLocation::Portable(expected.clone()));
    assert!(location.is_portable());
    for path in data_paths(&location) {
        assert_eq!(path.parent(), Some(expected.as_path()), "{path:?}");
    }
    assert_eq!(location.settings_file(), expected.join("config.toml"));
    assert_eq!(location.history_file(), expected.join("history.sqlite"));
    assert_eq!(location.logs_dir(), expected.join("logs"));
} // End of fn marker_beside_exe_moves_every_data_path_to_the_data_folder.

#[test]
fn without_marker_every_data_path_is_in_the_profile_folder() {
    let layout = Layout::new("p5-data-profile");

    let location = locate_data_location(&layout.exe(), Some(&layout.local())).unwrap();
    let expected: PathBuf = layout.local().join("Candor");

    assert_eq!(location, DataLocation::Profile(expected.clone()));
    assert!(!location.is_portable());
    for path in data_paths(&location) {
        assert_eq!(path.parent(), Some(expected.as_path()), "{path:?}");
        assert!(!path.starts_with(layout.app_dir()), "{path:?}");
    }
} // End of fn without_marker_every_data_path_is_in_the_profile_folder.

#[test]
fn portable_mode_does_not_need_local_app_data() {
    let layout = Layout::new("p5-data-no-local");
    layout.add_marker();

    let location = locate_data_location(&layout.exe(), None).unwrap();

    assert_eq!(location.dir(), layout.app_dir().join("data"));
} // End of fn portable_mode_does_not_need_local_app_data.

#[test]
fn installed_mode_without_local_app_data_is_refused() {
    let layout = Layout::new("p5-data-no-local-no-marker");

    let error = locate_data_location(&layout.exe(), None).unwrap_err();

    assert!(
        matches!(error, DataLocationError::NoLocalAppData),
        "{error:?}"
    );
} // End of fn installed_mode_without_local_app_data_is_refused.

#[test]
fn a_folder_named_like_the_marker_is_not_a_marker() {
    let layout = Layout::new("p5-data-marker-folder");
    std::fs::create_dir(layout.app_dir().join(PORTABLE_MARKER)).unwrap();

    let location = locate_data_location(&layout.exe(), Some(&layout.local())).unwrap();

    assert!(!has_portable_marker(&layout.app_dir()).unwrap());
    assert!(!location.is_portable());
} // End of fn a_folder_named_like_the_marker_is_not_a_marker.

#[test]
fn a_marker_elsewhere_does_not_switch_modes() {
    let layout = Layout::new("p5-data-marker-elsewhere");
    std::fs::write(layout.local().join(PORTABLE_MARKER), b"").unwrap();
    std::fs::write(layout.sandbox.path().join(PORTABLE_MARKER), b"").unwrap();

    let location = locate_data_location(&layout.exe(), Some(&layout.local())).unwrap();

    assert!(!location.is_portable());
} // End of fn a_marker_elsewhere_does_not_switch_modes.

#[test]
fn relative_paths_are_refused() {
    let layout = Layout::new("p5-data-relative");
    let relative_exe = Path::new("app").join("candor.exe");
    let relative_local = Path::new("Local");

    let exe_error = locate_data_location(&relative_exe, Some(&layout.local())).unwrap_err();
    let local_error = locate_data_location(&layout.exe(), Some(relative_local)).unwrap_err();

    assert!(
        matches!(exe_error, DataLocationError::NotAbsolute { ref path } if *path == relative_exe)
    );
    assert!(
        matches!(local_error, DataLocationError::NotAbsolute { ref path } if path == relative_local)
    );
} // End of fn relative_paths_are_refused.

#[test]
fn a_drive_root_has_no_executable_folder() {
    let layout = Layout::new("p5-data-root");
    let root: PathBuf = layout
        .sandbox
        .path()
        .ancestors()
        .last()
        .unwrap()
        .to_path_buf();

    let error = locate_data_location(&root, Some(&layout.local())).unwrap_err();

    assert!(
        matches!(error, DataLocationError::NoExeFolder { .. }),
        "{error:?}"
    );
} // End of fn a_drive_root_has_no_executable_folder.

#[test]
fn locating_creates_nothing() {
    let layout = Layout::new("p5-data-no-side-effect");
    let before: Vec<PathBuf> = layout.entries();

    let profile = locate_data_location(&layout.exe(), Some(&layout.local())).unwrap();
    layout.add_marker();
    let with_marker: Vec<PathBuf> = layout.entries();
    let portable = locate_data_location(&layout.exe(), Some(&layout.local())).unwrap();

    assert!(!profile.dir().exists());
    assert!(!portable.dir().exists());
    assert_eq!(before.len() + 1, with_marker.len());
    assert_eq!(layout.entries(), with_marker);
} // End of fn locating_creates_nothing.

#[test]
fn resolve_decides_from_the_given_answer_only() {
    let layout = Layout::new("p5-data-resolve");

    let portable = resolve_data_location(&layout.app_dir(), true, &layout.local());
    let profile = resolve_data_location(&layout.app_dir(), false, &layout.local());

    assert_eq!(
        portable,
        DataLocation::Portable(layout.app_dir().join("data"))
    );
    assert_eq!(
        profile,
        DataLocation::Profile(layout.local().join("Candor"))
    );
} // End of fn resolve_decides_from_the_given_answer_only.

#[cfg(windows)]
#[test]
fn folder_names_that_are_not_unicode_are_kept_exactly() {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    let layout = Layout::new("p5-data-wide");
    // An unpaired surrogate: a valid NTFS name that no String can hold.
    let wide_name: OsString = OsString::from_wide(&[0xD800, u16::from(b'x')]);
    let app_dir: PathBuf = layout.sandbox.path().join(&wide_name);
    std::fs::create_dir(&app_dir).unwrap();
    std::fs::write(app_dir.join(PORTABLE_MARKER), b"").unwrap();

    let location = locate_data_location(&app_dir.join("candor.exe"), None).unwrap();
    let expected: Vec<u16> = app_dir.join("data").as_os_str().encode_wide().collect();
    let actual: Vec<u16> = location.dir().as_os_str().encode_wide().collect();

    assert_eq!(actual, expected);
} // End of fn folder_names_that_are_not_unicode_are_kept_exactly.
