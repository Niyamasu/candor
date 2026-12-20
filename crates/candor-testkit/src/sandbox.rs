//! The `Sandbox` guard: every test file operation stays inside one folder under
//! `CANDOR_TEST_ROOT`, and real user data, the system drive and device paths are refused.
//!
//! Refusals are errors, never panics. The checks run on the path as given and again on the
//! path as resolved by the OS (`canonicalize` opens a handle and asks for its final path), so a
//! junction pointing out of the root is refused too.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The environment variable naming the folder test trees are created under.
pub const TEST_ROOT_VAR: &str = "CANDOR_TEST_ROOT";

/// Counter making sandbox folder names unique within one test process.
static NEXT_SANDBOX: AtomicU64 = AtomicU64::new(0);

/// Why a path was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// A device path (`\\.\`), or a `\\?\` path that is not a drive path (`GLOBALROOT`,
    /// volume GUID, `PhysicalDrive0`, a bare `\\?\D:`).
    DevicePath,
    /// A network (UNC) path, including an administrative share such as `\\localhost\C$`.
    NetworkPath,
    /// A user data folder outside the profile (OneDrive roots, `%PUBLIC%`) or a path inside it.
    UserData,
    /// The path is not absolute.
    NotAbsolute,
    /// The path contains a `..` segment.
    ParentTraversal,
    /// The Windows directory (`%SystemRoot%`) or a path inside it.
    WindowsDirectory,
    /// The user profile or a path inside it.
    UserProfile,
    /// The temp folder (`%TEMP%`) or a path inside it.
    TempDirectory,
    /// Anything on the system drive (`%SystemDrive%`).
    SystemDrive,
    /// A path outside the sandbox folder.
    OutsideRoot,
} // End of enum Refusal.

impl Refusal {
    /// A short lowercase description.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DevicePath => "device paths are never used by tests",
            Self::NetworkPath => "network paths are never used by tests",
            Self::UserData => "user data folders are never touched by tests",
            Self::NotAbsolute => "the path is not absolute",
            Self::ParentTraversal => "the path contains '..'",
            Self::WindowsDirectory => "the windows directory is never touched by tests",
            Self::UserProfile => "the user profile is never touched by tests",
            Self::TempDirectory => "the temp folder is never used by tests",
            Self::SystemDrive => "the system drive is never touched by tests",
            Self::OutsideRoot => "the path is outside the sandbox",
        } // End of match self.
    } // End of fn as_str.
} // End of impl Refusal.

/// A sandbox failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SandboxError {
    /// `CANDOR_TEST_ROOT` is not set, so tests refuse to create files anywhere.
    #[error(
        "{TEST_ROOT_VAR} is not set: set it to an empty folder on a non-system drive (for \
         example D:\\CandorTestRoot) before running tests that create files"
    )]
    RootNotSet,
    /// The configured root itself is refused.
    #[error("{TEST_ROOT_VAR}={} is refused: {}", .root.display(), .reason.as_str())]
    RootRefused {
        /// The configured root.
        root: PathBuf,
        /// Why it was refused.
        reason: Refusal,
    },
    /// A path given to the sandbox is refused.
    #[error("path {} is refused: {}", .path.display(), .reason.as_str())]
    PathRefused {
        /// The refused path.
        path: PathBuf,
        /// Why it was refused.
        reason: Refusal,
    },
    /// The sandbox name has characters other than ASCII letters, digits, `-` and `_`.
    #[error("sandbox name {0:?} must use only ASCII letters, digits, '-' and '_'")]
    InvalidName(String),
    /// A file-system call failed.
    #[error("{operation} failed for {}", .path.display())]
    Io {
        /// What was being done.
        operation: &'static str,
        /// The path involved.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
} // End of enum SandboxError.

/// Builds the error for a failed file-system call.
pub(crate) fn io_error(
    operation: &'static str,
    path: &Path,
    source: std::io::Error,
) -> SandboxError {
    SandboxError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
} // End of fn io_error.

/// The protected locations, read from the environment once per check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardEnv {
    /// `%SystemDrive%`, such as `C:`.
    pub system_drive: Option<String>,
    /// `%SystemRoot%`, such as `C:\Windows`.
    pub windows_dir: Option<PathBuf>,
    /// `%USERPROFILE%` (or `$HOME` elsewhere).
    pub user_profile: Option<PathBuf>,
    /// `%TEMP%` (or `$TMPDIR` elsewhere).
    pub temp_dir: Option<PathBuf>,
    /// User data folders that may lie outside the profile: `%OneDrive%`,
    /// `%OneDriveConsumer%`, `%OneDriveCommercial%` and `%PUBLIC%`.
    pub user_data: Vec<PathBuf>,
} // End of struct GuardEnv.

/// The variables naming user data folders that may lie outside the profile.
const USER_DATA_VARS: [&str; 4] = [
    "OneDrive",
    "OneDriveConsumer",
    "OneDriveCommercial",
    "PUBLIC",
];

impl GuardEnv {
    /// Reads the protected locations from the environment, with Windows defaults for the
    /// system drive and directory when the variables are missing.
    #[must_use]
    pub fn from_env() -> Self {
        let is_windows = cfg!(windows);
        let default_drive: Option<String> = is_windows.then(|| "C:".to_owned());
        let default_windows: Option<PathBuf> = is_windows.then(|| PathBuf::from(r"C:\Windows"));
        let system_drive: Option<String> = std::env::var("SystemDrive").ok().or(default_drive);
        let windows_dir: Option<PathBuf> = env_path("SystemRoot")
            .or_else(|| env_path("windir"))
            .or(default_windows);
        let user_profile: Option<PathBuf> = env_path("USERPROFILE").or_else(|| env_path("HOME"));
        let temp_dir: Option<PathBuf> = env_path("TEMP").or_else(|| env_path("TMPDIR"));
        let user_data: Vec<PathBuf> = USER_DATA_VARS.into_iter().filter_map(env_path).collect();

        Self {
            system_drive,
            windows_dir,
            user_profile,
            temp_dir,
            user_data,
        }
    } // End of fn from_env.
} // End of impl GuardEnv.

/// Reads an environment variable as a path, ignoring empty values.
fn env_path(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    let is_empty = value.is_empty();

    if is_empty {
        None
    } else {
        Some(PathBuf::from(value))
    }
} // End of fn env_path.

/// UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// UTF-16 slash.
const SLASH: u16 = 0x2F;

/// UTF-16 dot.
const DOT: u16 = 0x2E;

/// The UTF-16 units of `text` (for the ASCII prefixes compared below).
fn units_of(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
} // End of fn units_of.

/// The path's UTF-16 units with slashes turned into backslashes and each unit case-folded;
/// lossless, so names with unpaired surrogates compare exactly.
fn folded_units(path: &Path) -> Vec<u16> {
    os_units(path.as_os_str())
        .into_iter()
        .map(fold_unit)
        .collect()
} // End of fn folded_units.

/// The UTF-16 units of `text` (WTF-8 elsewhere is not a Windows path; there, its UTF-8 form).
fn os_units(text: &std::ffi::OsStr) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        text.encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        text.to_string_lossy().encode_utf16().collect()
    }
} // End of fn os_units.

/// One unit, slash turned into backslash, lowercased when it is a character whose lowercase is
/// one character of the same plane; any other unit (a surrogate, for example) is kept.
fn fold_unit(unit: u16) -> u16 {
    let is_slash = unit == SLASH;

    if is_slash {
        return BACKSLASH;
    } // End of if is_slash.

    char::from_u32(u32::from(unit))
        .and_then(single_lowercase)
        .unwrap_or(unit)
} // End of fn fold_unit.

/// The lowercase of `character` as one UTF-16 unit, when it is exactly one such unit.
fn single_lowercase(character: char) -> Option<u16> {
    let mut lower = character.to_lowercase();
    let first: char = lower.next()?;
    let has_more = lower.next().is_some();

    if has_more {
        return None;
    } // End of if has_more.

    u16::try_from(u32::from(first)).ok()
} // End of fn single_lowercase.

/// Normalizes a path for comparison, in UTF-16 units: backslashes, case-folded, no verbatim
/// prefix, no trailing separator.
fn normalized(path: &Path) -> Vec<u16> {
    let folded: Vec<u16> = folded_units(path);
    let verbatim_unc: Vec<u16> = units_of(r"\\?\unc\");
    let verbatim: Vec<u16> = units_of(r"\\?\");
    let mut plain: Vec<u16> = if let Some(rest) = folded.strip_prefix(verbatim_unc.as_slice()) {
        [BACKSLASH, BACKSLASH].iter().chain(rest).copied().collect()
    } else if let Some(rest) = folded.strip_prefix(verbatim.as_slice()) {
        rest.to_vec()
    } else {
        folded
    }; // End of if let verbatim prefix.

    let kept: usize = plain
        .iter()
        .rposition(|unit| *unit != BACKSLASH)
        .map_or(0, |last| last + 1);

    plain.truncate(kept);
    plain
} // End of fn normalized.

/// True when `path` equals `base` or lies inside it (component boundary, case-insensitive).
fn is_within(path: &Path, base: &Path) -> bool {
    let path_units: Vec<u16> = normalized(path);
    let base_units: Vec<u16> = normalized(base);
    let is_same = path_units == base_units;
    let is_inside = path_units
        .strip_prefix(base_units.as_slice())
        .is_some_and(|rest| rest.first() == Some(&BACKSLASH));
    let has_base = !base_units.is_empty();

    has_base && (is_same || is_inside)
} // End of fn is_within.

/// True for device paths (`\\.\`, `\??\`) and for every `\\?\` path that is neither a
/// drive path (`\\?\X:\...`) nor a UNC path (`\\?\UNC\...`, refused as a network path).
fn is_device_path(path: &Path) -> bool {
    let text: Vec<u16> = folded_units(path);
    let is_device = text.starts_with(&units_of(r"\\.\")) || text.starts_with(&units_of(r"\??\"));
    let verbatim_prefix: Vec<u16> = units_of(r"\\?\");
    let unc_prefix: Vec<u16> = units_of(r"unc\");
    let verbatim_rest: Option<&[u16]> = text.strip_prefix(verbatim_prefix.as_slice());
    let is_other_verbatim = verbatim_rest
        .is_some_and(|rest| !is_verbatim_drive(rest) && !rest.starts_with(&unc_prefix));

    is_device || is_other_verbatim
} // End of fn is_device_path.

/// True when the text after `\\?\` starts with a drive letter, a colon and a backslash.
fn is_verbatim_drive(rest: &[u16]) -> bool {
    matches!(rest, [letter, 0x3A, BACKSLASH, ..] if is_ascii_letter(*letter))
} // End of fn is_verbatim_drive.

/// True for an ASCII letter unit.
fn is_ascii_letter(unit: u16) -> bool {
    u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_alphabetic())
} // End of fn is_ascii_letter.

/// True for a network path: UNC (`\\server\share`) or verbatim UNC (`\\?\UNC\...`). Device
/// paths are refused before this check, so `\\.\` never reaches it.
fn is_network_path(path: &Path) -> bool {
    normalized(path).starts_with(&[BACKSLASH, BACKSLASH])
} // End of fn is_network_path.

/// True when the path is on the system drive.
fn is_on_system_drive(path: &Path, system_drive: &str) -> bool {
    let path_text: Vec<u16> = normalized(path);
    let drive_text: Vec<u16> = normalized(Path::new(system_drive));
    let has_drive = !drive_text.is_empty();
    let is_drive_root = path_text == drive_text;
    let is_on_drive = path_text
        .strip_prefix(drive_text.as_slice())
        .is_some_and(|rest| rest.first() == Some(&BACKSLASH));

    has_drive && (is_drive_root || is_on_drive)
} // End of fn is_on_system_drive.

/// True when the path has a `..` segment. Checked on the text, because verbatim (`\\?\`)
/// paths do not parse `..` as a parent component and `PathBuf::push` silently resolves it.
fn has_parent_segment(path: &Path) -> bool {
    normalized(path)
        .split(|unit| *unit == BACKSLASH)
        .any(|segment| segment == [DOT, DOT])
} // End of fn has_parent_segment.

/// Returns why `path` must never be touched by a test, or `None` when only the root check is
/// left. Checks run most specific first so each refusal reports its own reason.
#[must_use]
pub fn protected_location(path: &Path, env: &GuardEnv) -> Option<Refusal> {
    let has_traversal = has_parent_segment(path);
    let in_windows = env
        .windows_dir
        .as_deref()
        .is_some_and(|dir| is_within(path, dir));
    let in_profile = env
        .user_profile
        .as_deref()
        .is_some_and(|dir| is_within(path, dir));
    let in_temp = env
        .temp_dir
        .as_deref()
        .is_some_and(|dir| is_within(path, dir));
    let on_system = env
        .system_drive
        .as_deref()
        .is_some_and(|drive| is_on_system_drive(path, drive));
    let in_user_data = env.user_data.iter().any(|dir| is_within(path, dir));

    let checks: [(bool, Refusal); 9] = [
        (is_device_path(path), Refusal::DevicePath),
        (is_network_path(path), Refusal::NetworkPath),
        (!path.is_absolute(), Refusal::NotAbsolute),
        (has_traversal, Refusal::ParentTraversal),
        (in_windows, Refusal::WindowsDirectory),
        (in_profile, Refusal::UserProfile),
        (in_user_data, Refusal::UserData),
        (in_temp, Refusal::TempDirectory),
        (on_system, Refusal::SystemDrive),
    ];

    checks
        .iter()
        .find(|(is_refused, _)| *is_refused)
        .map(|(_, reason)| *reason)
} // End of fn protected_location.

/// One private folder under `CANDOR_TEST_ROOT`, removed when the sandbox is dropped.
#[derive(Debug)]
pub struct Sandbox {
    dir: PathBuf,
    env: GuardEnv,
    keep: bool,
} // End of struct Sandbox.

impl Sandbox {
    /// Creates a fresh folder named after `name` under `CANDOR_TEST_ROOT`.
    ///
    /// # Errors
    ///
    /// [`SandboxError::RootNotSet`] when the variable is missing, [`SandboxError::RootRefused`]
    /// when the root is on the system drive, in the profile, the Windows directory, the temp
    /// folder or a device path (as given or as resolved), and [`SandboxError::Io`] when the
    /// folder cannot be created.
    pub fn new(name: &str) -> Result<Self, SandboxError> {
        let root: PathBuf = std::env::var_os(TEST_ROOT_VAR)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or(SandboxError::RootNotSet)?;
        let env: GuardEnv = GuardEnv::from_env();

        Self::create_in(&root, name, env)
    } // End of fn new.

    /// Creates a sandbox under an explicit root with explicit protected locations (used by the
    /// guard's own tests; other tests use [`Sandbox::new`]).
    ///
    /// # Errors
    ///
    /// The same as [`Sandbox::new`], except that the variable is not read.
    pub fn create_in(root: &Path, name: &str, env: GuardEnv) -> Result<Self, SandboxError> {
        validate_name(name)?;
        check_root(root, &env)?;
        // Resolve through any existing junction before creating anything, so a root under a
        // link to a protected folder is refused before a folder is made there.
        check_root(&resolve_existing_prefix(root)?, &env)?;
        fs::create_dir_all(root).map_err(|source| io_error("create test root", root, source))?;

        let resolved_root: PathBuf =
            fs::canonicalize(root).map_err(|source| io_error("resolve test root", root, source))?;

        check_root(&resolved_root, &env)?;

        let dir: PathBuf = resolved_root.join(unique_folder_name(name));

        fs::create_dir(&dir).map_err(|source| io_error("create sandbox folder", &dir, source))?;
        Ok(Self {
            dir,
            env,
            keep: false,
        })
    } // End of fn create_in.

    /// The sandbox folder (resolved, absolute).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    } // End of fn path.

    /// Keeps the folder after the sandbox is dropped, for inspecting a failed test.
    pub fn keep(&mut self) {
        self.keep = true;
    } // End of fn keep.

    /// Resolves `path` (absolute, or relative to the sandbox) and refuses anything outside the
    /// sandbox folder or in a protected location, before and after the OS resolves it.
    ///
    /// # Errors
    ///
    /// [`SandboxError::PathRefused`] with the reason, or [`SandboxError::Io`] when the nearest
    /// existing ancestor cannot be resolved.
    pub fn check(&self, path: &Path) -> Result<PathBuf, SandboxError> {
        let has_traversal = has_parent_segment(path);

        if has_traversal {
            return Err(SandboxError::PathRefused {
                path: path.to_path_buf(),
                reason: Refusal::ParentTraversal,
            });
        } // End of if has_traversal.

        let candidate: PathBuf = if path.is_absolute() || is_device_path(path) {
            path.to_path_buf()
        } else {
            self.dir.join(path)
        }; // End of if is_absolute.

        self.refuse_unless_inside(&candidate)?;

        let resolved: PathBuf = resolve_existing_prefix(&candidate)?;

        self.refuse_unless_inside(&resolved)?;
        Ok(resolved)
    } // End of fn check.

    /// Refuses `path` when it is protected or outside the sandbox folder.
    fn refuse_unless_inside(&self, path: &Path) -> Result<(), SandboxError> {
        let protected: Option<Refusal> = protected_location(path, &self.env);
        let is_outside = !is_within(path, &self.dir);
        let reason: Option<Refusal> = protected.or(is_outside.then_some(Refusal::OutsideRoot));

        match reason {
            Some(refusal) => Err(SandboxError::PathRefused {
                path: path.to_path_buf(),
                reason: refusal,
            }),
            None => Ok(()),
        } // End of match reason.
    } // End of fn refuse_unless_inside.
} // End of impl Sandbox.

impl Drop for Sandbox {
    fn drop(&mut self) {
        let should_remove = !self.keep;

        if should_remove {
            // A failed cleanup leaves a folder under the test root, which is harmless and
            // visible; Drop cannot report it.
            let removed = fs::remove_dir_all(&self.dir);

            drop(removed);
        } // End of if should_remove.
    } // End of fn drop.
} // End of impl Drop for Sandbox.

/// Refuses a sandbox name that could escape its folder.
fn validate_name(name: &str) -> Result<(), SandboxError> {
    let is_valid = !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        });

    if is_valid {
        Ok(())
    } else {
        Err(SandboxError::InvalidName(name.to_owned()))
    } // End of if is_valid.
} // End of fn validate_name.

/// Refuses a test root that is protected.
fn check_root(root: &Path, env: &GuardEnv) -> Result<(), SandboxError> {
    match protected_location(root, env) {
        Some(reason) => Err(SandboxError::RootRefused {
            root: root.to_path_buf(),
            reason,
        }),
        None => Ok(()),
    } // End of match protected_location.
} // End of fn check_root.

/// A folder name unique to this process, this sandbox and this moment.
fn unique_folder_name(name: &str) -> String {
    let sequence: u64 = NEXT_SANDBOX.fetch_add(1, Ordering::Relaxed);
    let process: u32 = std::process::id();
    let nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());

    format!("{name}-{process}-{sequence}-{nanos}")
} // End of fn unique_folder_name.

/// True when nothing, not even a (broken) link, exists at `path`.
fn is_missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err()
} // End of fn is_missing.

/// Resolves the longest existing prefix of `path` through the OS and appends the rest; a link
/// whose target cannot be resolved is an error.
fn resolve_existing_prefix(path: &Path) -> Result<PathBuf, SandboxError> {
    let mut existing: &Path = path;
    let mut missing: Vec<&std::ffi::OsStr> = Vec::new();

    // `symlink_metadata` sees a link itself, so a broken link stops the walk and fails to
    // resolve below instead of passing as a missing name.
    while is_missing(existing) {
        let Some(name) = existing.file_name() else {
            break;
        }; // End of let-else name.
        let Some(parent) = existing.parent() else {
            break;
        }; // End of let-else parent.

        missing.push(name);
        existing = parent;
    } // End of while is_missing.

    let resolved: PathBuf =
        fs::canonicalize(existing).map_err(|source| io_error("resolve path", existing, source))?;
    let full: PathBuf = missing
        .iter()
        .rev()
        .fold(resolved, |acc, name| acc.join(name));

    Ok(full)
} // End of fn resolve_existing_prefix.

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn sandbox_compares_paths_by_utf16_units_not_lossy_text() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let prefix: Vec<u16> = units_of(r"D:\root\a");
        let base = PathBuf::from(OsString::from_wide(
            &[prefix.as_slice(), &[0xD800]].concat(),
        ));
        let other = PathBuf::from(OsString::from_wide(
            &[prefix.as_slice(), &[0xD801], &units_of(r"\x")].concat(),
        ));
        let inside = base.join("x");

        assert!(!is_within(&other, &base));
        assert!(is_within(&inside, &base));
        assert!(is_within(
            Path::new(r"\\?\d:\ROOT\A\b"),
            Path::new(r"D:\root\a")
        ));
    } // End of fn sandbox_compares_paths_by_utf16_units_not_lossy_text.

    fn windows_env() -> GuardEnv {
        GuardEnv {
            system_drive: Some("C:".to_owned()),
            windows_dir: Some(PathBuf::from(r"C:\Windows")),
            user_profile: Some(PathBuf::from(r"C:\Users\Someone")),
            temp_dir: Some(PathBuf::from(r"E:\Temp")),
            user_data: vec![
                PathBuf::from(r"E:\OneDrive - Contoso"),
                PathBuf::from(r"C:\Users\Public"),
            ],
        }
    } // End of fn windows_env.

    fn reason(path: &str) -> Option<Refusal> {
        protected_location(Path::new(path), &windows_env())
    } // End of fn reason.

    #[test]
    fn device_paths_are_refused() {
        assert_eq!(reason(r"\\.\C:"), Some(Refusal::DevicePath));
        assert_eq!(reason(r"\\.\PhysicalDrive0"), Some(Refusal::DevicePath));
        assert_eq!(
            reason(r"\\?\GLOBALROOT\Device\HarddiskVolume1"),
            Some(Refusal::DevicePath)
        );
        assert_eq!(reason(r"\\?\Volume{0000}\x"), Some(Refusal::DevicePath));
        assert_eq!(reason(r"\\?\PhysicalDrive0"), Some(Refusal::DevicePath));
        assert_eq!(reason(r"\\?\D:"), Some(Refusal::DevicePath));
        assert_eq!(reason(r"\\?\D:\CandorTestRoot"), None);
    } // End of fn device_paths_are_refused.

    #[test]
    fn network_paths_are_refused_as_given_and_in_verbatim_form() {
        assert_eq!(
            reason(r"\\localhost\C$\CandorTestRoot"),
            Some(Refusal::NetworkPath)
        );
        assert_eq!(
            reason(r"\\?\UNC\localhost\c$\CandorTestRoot"),
            Some(Refusal::NetworkPath)
        );
        assert_eq!(reason(r"\\server\share\x"), Some(Refusal::NetworkPath));
    } // End of fn network_paths_are_refused_as_given_and_in_verbatim_form.

    #[test]
    fn user_data_folders_outside_the_profile_are_refused() {
        assert_eq!(
            reason(r"E:\OneDrive - Contoso\Docs"),
            Some(Refusal::UserData)
        );
        assert_eq!(reason(r"E:\OneDrive - Contoso"), Some(Refusal::UserData));
        assert_eq!(reason(r"E:\OneDriveOther"), None);
    } // End of fn user_data_folders_outside_the_profile_are_refused.

    #[cfg(windows)]
    #[test]
    fn windows_directory_is_refused() {
        assert_eq!(reason(r"C:\Windows"), Some(Refusal::WindowsDirectory));
        assert_eq!(
            reason(r"c:\windows\system32\x.dll"),
            Some(Refusal::WindowsDirectory)
        );
        assert_eq!(
            reason(r"\\?\C:\Windows\Temp"),
            Some(Refusal::WindowsDirectory)
        );
    } // End of fn windows_directory_is_refused.

    #[cfg(windows)]
    #[test]
    fn user_profile_is_refused() {
        assert_eq!(reason(r"C:\Users\Someone"), Some(Refusal::UserProfile));
        assert_eq!(
            reason(r"C:\Users\Someone\Documents\a.txt"),
            Some(Refusal::UserProfile)
        );
    } // End of fn user_profile_is_refused.

    #[cfg(windows)]
    #[test]
    fn system_drive_root_and_anything_on_it_is_refused() {
        assert_eq!(reason(r"C:\"), Some(Refusal::SystemDrive));
        assert_eq!(reason(r"C:\data\tests"), Some(Refusal::SystemDrive));
        assert_eq!(reason(r"D:\CandorTestRoot"), None);
        assert_eq!(reason(r"C:\Windowsish"), Some(Refusal::SystemDrive));
    } // End of fn system_drive_root_and_anything_on_it_is_refused.

    #[cfg(windows)]
    #[test]
    fn temp_folder_relative_and_traversal_paths_are_refused() {
        assert_eq!(reason(r"E:\Temp\x"), Some(Refusal::TempDirectory));
        assert_eq!(reason(r"relative\x"), Some(Refusal::NotAbsolute));
        assert_eq!(
            reason(r"D:\root\..\elsewhere"),
            Some(Refusal::ParentTraversal)
        );
        assert_eq!(
            reason(r"\\?\D:\root\..\elsewhere"),
            Some(Refusal::ParentTraversal)
        );
    } // End of fn temp_folder_relative_and_traversal_paths_are_refused.

    #[cfg(windows)]
    #[test]
    fn real_environment_protects_profile_windows_and_system_drive() {
        let env = GuardEnv::from_env();
        let profile: PathBuf = env.user_profile.clone().unwrap();
        let windows: PathBuf = env.windows_dir.clone().unwrap();
        let drive_root: PathBuf = PathBuf::from(format!("{}\\", env.system_drive.clone().unwrap()));

        assert!(protected_location(&profile, &env).is_some());
        assert_eq!(
            protected_location(&windows, &env),
            Some(Refusal::WindowsDirectory)
        );
        assert!(protected_location(&drive_root, &env).is_some());
        assert_eq!(
            protected_location(Path::new(r"\\.\C:"), &env),
            Some(Refusal::DevicePath)
        );
    } // End of fn real_environment_protects_profile_windows_and_system_drive.

    #[test]
    fn sandbox_names_cannot_escape() {
        let result = validate_name("../x");

        assert!(matches!(result, Err(SandboxError::InvalidName(_))));
        assert!(validate_name("lnk_tests-1").is_ok());
    } // End of fn sandbox_names_cannot_escape.

    #[cfg(windows)]
    #[test]
    fn a_root_on_the_system_drive_is_refused_before_anything_is_created() {
        let root = Path::new(r"C:\CandorShouldNeverExist");

        let result = Sandbox::create_in(root, "guard", windows_env());

        assert!(matches!(
            result,
            Err(SandboxError::RootRefused {
                reason: Refusal::SystemDrive,
                ..
            })
        ));
        assert!(!root.exists());
    } // End of fn a_root_on_the_system_drive_is_refused_before_anything_is_created.
} // End of mod tests.
