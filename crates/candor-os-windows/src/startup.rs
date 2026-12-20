//! [`WindowsStartupStore`]: Run and RunOnce keys, Startup folders, `StartupApproved` values,
//! browser profile files and (through `crate::boot_events`) boot-time events.
//!
//! Registry access goes through [`crate::registry::RegKey`] with the least rights per call
//! (`KEY_READ`, or `KEY_QUERY_VALUE | KEY_SET_VALUE` on the one `StartupApproved` subkey of
//! HKCU). Machine-scope writes are refused before any registry call (PLAN.md D.4); a missing
//! `StartupApproved` subkey is never created.
//!
//! Files (`.lnk` shortcuts, browser profile files) are read through
//! [`WindowsContentReader`]: read-only, last-access time frozen, cloud placeholders and
//! reparse points refused before any open, so nothing is hydrated or followed. A shortcut the
//! reader refuses (for example an all-users shortcut whose last-access time a standard user
//! cannot freeze) is listed without its bytes and reported in [`StartupListing::issues`].
//!
//! Where the approval values live (probed 2026-12-19, read-only, `reg query`): HKCU entries in
//! `HKCU\...\Explorer\StartupApproved\{Run,Run32,StartupFolder}`, HKLM entries in
//! `HKLM\...\Explorer\StartupApproved\{Run,Run32,StartupFolder}`.
//!
//! Tests point every key and folder at `HKCU\Software\CandorTest\...` and a sandbox folder
//! through [`WindowsStartupStore::with_roots`] and [`StartupRoots::under_test_key`].

use std::ffi::{OsStr, OsString};
use std::fs::DirEntry;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use candor_os::startup::{MAX_BROWSER_FILE_BYTES, MAX_SHORTCUT_BYTES};
use candor_os::{
    ApprovedKind, ApprovedSlot, BootEvent, Browser, BrowserFileKind, BrowserProfileFile,
    CancelToken, ContentHandle, ContentReader, FileAttributes, OsError, OsErrorKind, OsOperation,
    OsTarget, RegistryHive, RegistryView, StartupEntry, StartupListing, StartupScope,
    StartupSource, StartupSourceIssue, StartupStore, WideText,
};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_LocalAppData, FOLDERID_RoamingAppData, FOLDERID_Startup,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::GUID;

use crate::com::CoTaskString;
use crate::content::WindowsContentReader;
use crate::error::from_windows;
use crate::registry::{RegAccess, RegKey, RegValue, key_display, value_text};

/// The registry path every test root must sit under (in HKCU).
pub const TEST_KEY_PREFIX: &str = r"Software\CandorTest\";

/// The UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// `HKCU` / `HKLM` `...\CurrentVersion` (Run and RunOnce live below it).
const CURRENT_VERSION_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion";

/// The HKCU path of the 32-bit Run and RunOnce keys.
const USER_WOW_CURRENT_VERSION_KEY: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion";

/// The `StartupApproved` key below `...\CurrentVersion`.
const APPROVED_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

/// The Chrome profile root below `%LOCALAPPDATA%`.
const CHROME_USER_DATA: &str = r"Google\Chrome\User Data";

/// The Edge profile root below `%LOCALAPPDATA%`.
const EDGE_USER_DATA: &str = r"Microsoft\Edge\User Data";

/// The Firefox profile root below `%APPDATA%`.
const FIREFOX_PROFILES: &str = r"Mozilla\Firefox\Profiles";

/// A registry key: hive, the view it is opened through and its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegLocation {
    /// The hive.
    pub hive: RegistryHive,
    /// The view the key is opened through.
    pub view: RegistryView,
    /// The key path below the hive.
    pub path: WideText,
} // End of struct RegLocation.

/// A shell known folder the store reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupKnownFolder {
    /// `FOLDERID_Startup` (the user's Startup folder).
    UserStartup,
    /// `FOLDERID_CommonStartup` (the all-users Startup folder).
    CommonStartup,
    /// `FOLDERID_LocalAppData` (Chrome and Edge profiles).
    LocalAppData,
    /// `FOLDERID_RoamingAppData` (Firefox profiles).
    RoamingAppData,
} // End of enum StartupKnownFolder.

/// Where a folder comes from: a known folder, or a fixed path (tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderRoot {
    /// Resolved through `SHGetKnownFolderPath` when read.
    Known(StartupKnownFolder),
    /// A fixed path.
    Path(PathBuf),
} // End of enum FolderRoot.

/// Every key and folder the store reads or writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupRoots {
    /// The HKCU key holding the native `Run` and `RunOnce` keys.
    pub user_run: RegLocation,
    /// The HKCU key holding the 32-bit `Run` and `RunOnce` keys.
    pub user_run32: RegLocation,
    /// The HKLM key holding the native `Run` and `RunOnce` keys.
    pub machine_run: RegLocation,
    /// The HKLM key holding the 32-bit `Run` and `RunOnce` keys.
    pub machine_run32: RegLocation,
    /// The user's `StartupApproved` key (the only key ever written; must be in HKCU).
    pub user_approved: RegLocation,
    /// The machine's `StartupApproved` key (read only).
    pub machine_approved: RegLocation,
    /// The user's Startup folder.
    pub user_startup: FolderRoot,
    /// The all-users Startup folder.
    pub common_startup: FolderRoot,
    /// The local application data folder (Chrome, Edge).
    pub local_app_data: FolderRoot,
    /// The roaming application data folder (Firefox).
    pub roaming_app_data: FolderRoot,
} // End of struct StartupRoots.

impl StartupRoots {
    /// The real locations of the current user and the machine.
    #[must_use]
    pub fn real() -> Self {
        Self {
            user_run: location(
                RegistryHive::CurrentUser,
                RegistryView::Native,
                CURRENT_VERSION_KEY,
            ),
            user_run32: location(
                RegistryHive::CurrentUser,
                RegistryView::Native,
                USER_WOW_CURRENT_VERSION_KEY,
            ),
            machine_run: location(
                RegistryHive::LocalMachine,
                RegistryView::Native,
                CURRENT_VERSION_KEY,
            ),
            machine_run32: location(
                RegistryHive::LocalMachine,
                RegistryView::Wow6432,
                CURRENT_VERSION_KEY,
            ),
            user_approved: location(
                RegistryHive::CurrentUser,
                RegistryView::Native,
                APPROVED_KEY,
            ),
            machine_approved: location(
                RegistryHive::LocalMachine,
                RegistryView::Native,
                APPROVED_KEY,
            ),
            user_startup: FolderRoot::Known(StartupKnownFolder::UserStartup),
            common_startup: FolderRoot::Known(StartupKnownFolder::CommonStartup),
            local_app_data: FolderRoot::Known(StartupKnownFolder::LocalAppData),
            roaming_app_data: FolderRoot::Known(StartupKnownFolder::RoamingAppData),
        }
    } // End of fn real.

    /// Test roots: every key below `HKCU\<key>` (`User`, `User32`, `Machine`, `Machine32`,
    /// `User\Approved`, `Machine\Approved`) and every folder below `folder` (`UserStartup`,
    /// `CommonStartup`, `LocalAppData`, `RoamingAppData`).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `WriteStartupApproved`, kind `InvalidData`, when `key` is not
    /// strictly below [`TEST_KEY_PREFIX`] (case-insensitive) or holds a NUL unit.
    pub fn under_test_key(key: &WideText, folder: &Path) -> Result<Self, OsError> {
        let is_test_key = is_under_test_prefix(key);

        if !is_test_key {
            let target = OsTarget::Registry(key_display(RegistryHive::CurrentUser, key));

            return Err(OsError::new(
                OsOperation::WriteStartupApproved,
                target,
                OsErrorKind::InvalidData,
            ));
        } // End of if not a test key.

        let test_location =
            |child: &str| location_units(join_key(key, &WideText::from_str_units(child)));

        Ok(Self {
            user_run: test_location("User"),
            user_run32: test_location("User32"),
            machine_run: test_location("Machine"),
            machine_run32: test_location("Machine32"),
            user_approved: test_location(r"User\Approved"),
            machine_approved: test_location(r"Machine\Approved"),
            user_startup: FolderRoot::Path(folder.join("UserStartup")),
            common_startup: FolderRoot::Path(folder.join("CommonStartup")),
            local_app_data: FolderRoot::Path(folder.join("LocalAppData")),
            roaming_app_data: FolderRoot::Path(folder.join("RoamingAppData")),
        })
    } // End of fn under_test_key.
} // End of impl StartupRoots.

/// The Windows startup store.
#[derive(Debug, Clone)]
pub struct WindowsStartupStore {
    /// The keys and folders read and written.
    roots: StartupRoots,
} // End of struct WindowsStartupStore.

impl Default for WindowsStartupStore {
    fn default() -> Self {
        Self::new()
    } // End of fn default.
} // End of impl Default for WindowsStartupStore.

impl WindowsStartupStore {
    /// A store over the real HKCU, HKLM and Startup folders.
    #[must_use]
    pub fn new() -> Self {
        Self::with_roots(StartupRoots::real())
    } // End of fn new.

    /// A store over `roots` (tests use [`StartupRoots::under_test_key`]).
    #[must_use]
    pub fn with_roots(roots: StartupRoots) -> Self {
        Self { roots }
    } // End of fn with_roots.

    /// The sources [`StartupStore::entries`] reads, in order.
    fn planned_sources(&self) -> Vec<PlannedSource<'_>> {
        let registry_roots: [(StartupScope, RegistryView, &RegLocation); 4] = [
            (
                StartupScope::User,
                RegistryView::Native,
                &self.roots.user_run,
            ),
            (
                StartupScope::User,
                RegistryView::Wow6432,
                &self.roots.user_run32,
            ),
            (
                StartupScope::Machine,
                RegistryView::Native,
                &self.roots.machine_run,
            ),
            (
                StartupScope::Machine,
                RegistryView::Wow6432,
                &self.roots.machine_run32,
            ),
        ];
        let mut sources: Vec<PlannedSource<'_>> = Vec::with_capacity(10);

        for (scope, view, base) in registry_roots {
            sources.push(PlannedSource::Registry {
                source: StartupSource::Run { scope, view },
                base,
                child: "Run",
            });
            sources.push(PlannedSource::Registry {
                source: StartupSource::RunOnce { scope, view },
                base,
                child: "RunOnce",
            });
        } // End of for registry_roots.

        sources.push(PlannedSource::Folder {
            scope: StartupScope::User,
            root: &self.roots.user_startup,
        });
        sources.push(PlannedSource::Folder {
            scope: StartupScope::Machine,
            root: &self.roots.common_startup,
        });
        sources
    } // End of fn planned_sources.

    /// Reads one planned source.
    fn read_source(
        &self,
        planned: &PlannedSource<'_>,
        cancel: &CancelToken,
    ) -> Result<SourceOutcome, OsError> {
        match planned {
            PlannedSource::Registry {
                source,
                base,
                child,
            } => self.read_registry_source(*source, base, child),
            PlannedSource::Folder { scope, root } => self.read_folder_source(*scope, root, cancel),
        } // End of match planned.
    } // End of fn read_source.

    /// Reads one Run or RunOnce key with the approval value of each entry.
    fn read_registry_source(
        &self,
        source: StartupSource,
        base: &RegLocation,
        child: &str,
    ) -> Result<SourceOutcome, OsError> {
        let operation = OsOperation::ListStartupEntries;
        let path: WideText = join_key(&base.path, &WideText::from_str_units(child));
        let values: Vec<(WideText, RegValue)> =
            read_key_values(base.hive, base.view, &path, operation)?;
        let approved_kind: Option<ApprovedKind> = approved_kind_of(source);
        let approvals: Vec<(WideText, RegValue)> = match approved_kind {
            Some(kind) => self.approval_values(scope_of(source), kind, operation)?,
            None => Vec::new(),
        }; // End of match approved_kind.

        let entries: Vec<StartupEntry> = values
            .into_iter()
            .map(|(name, value)| run_entry(source, name, &value, approved_kind, &approvals))
            .collect();

        Ok(SourceOutcome {
            entries,
            problems: Vec::new(),
        })
    } // End of fn read_registry_source.

    /// Every value of the `StartupApproved\<kind>` key of `scope` (empty when it is missing).
    fn approval_values(
        &self,
        scope: StartupScope,
        kind: ApprovedKind,
        operation: OsOperation,
    ) -> Result<Vec<(WideText, RegValue)>, OsError> {
        let base: &RegLocation = self.approved_base(scope);
        let path: WideText = approved_path(base, kind);

        read_key_values(base.hive, base.view, &path, operation)
    } // End of fn approval_values.

    /// The `StartupApproved` key of `scope`.
    fn approved_base(&self, scope: StartupScope) -> &RegLocation {
        match scope {
            StartupScope::User => &self.roots.user_approved,
            StartupScope::Machine => &self.roots.machine_approved,
        } // End of match scope.
    } // End of fn approved_base.

    /// Reads one Startup folder: every file except `desktop.ini`, with the bytes of `.lnk`
    /// shortcuts; a shortcut that cannot be read is a problem, not a failure of the source.
    fn read_folder_source(
        &self,
        scope: StartupScope,
        root: &FolderRoot,
        cancel: &CancelToken,
    ) -> Result<SourceOutcome, OsError> {
        let operation = OsOperation::ListStartupEntries;
        let folder: PathBuf = resolve_folder(root, operation)?;
        let files: Vec<DirEntry> = list_folder(&folder, operation)?;
        let approvals: Vec<(WideText, RegValue)> =
            self.approval_values(scope, ApprovedKind::StartupFolder, operation)?;
        let mut outcome = SourceOutcome {
            entries: Vec::with_capacity(files.len()),
            problems: Vec::new(),
        };

        for file in files {
            check_cancel(cancel, operation)?;

            let Some(name) = startup_file_name(&file) else {
                continue;
            }; // End of let-else name.
            let path: PathBuf = file.path();
            let shortcut: Option<Vec<u8>> = read_shortcut(&name, &path, &mut outcome.problems);
            let entry: StartupEntry = folder_entry(scope, name, path, shortcut, &approvals);

            outcome.entries.push(entry);
        } // End of for file.

        Ok(outcome)
    } // End of fn read_folder_source.

    /// The Chrome or Edge profile files below `user_data`.
    fn chromium_files(
        &self,
        browser: Browser,
        user_data: &Path,
        cancel: &CancelToken,
    ) -> Result<Vec<BrowserProfileFile>, OsError> {
        let operation = OsOperation::ReadBrowserProfile;
        let profiles: Vec<PathBuf> = list_profile_dirs(user_data, operation)?;
        let kinds: [(BrowserFileKind, &str); 2] = [
            (BrowserFileKind::Preferences, "Preferences"),
            (BrowserFileKind::SecurePreferences, "Secure Preferences"),
        ];
        let mut files: Vec<BrowserProfileFile> = Vec::new();

        for profile in profiles {
            check_cancel(cancel, operation)?;

            for (kind, file_name) in kinds {
                let found: Option<BrowserProfileFile> =
                    profile_file(browser, &profile, kind, file_name)?;

                files.extend(found);
            } // End of for kinds.
        } // End of for profile.

        Ok(files)
    } // End of fn chromium_files.

    /// The Firefox `extensions.json` files below `profiles_root`.
    fn firefox_files(
        &self,
        profiles_root: &Path,
        cancel: &CancelToken,
    ) -> Result<Vec<BrowserProfileFile>, OsError> {
        let operation = OsOperation::ReadBrowserProfile;
        let profiles: Vec<PathBuf> = list_profile_dirs(profiles_root, operation)?;
        let mut files: Vec<BrowserProfileFile> = Vec::new();

        for profile in profiles {
            check_cancel(cancel, operation)?;

            let found: Option<BrowserProfileFile> = profile_file(
                Browser::Firefox,
                &profile,
                BrowserFileKind::FirefoxExtensions,
                "extensions.json",
            )?;

            files.extend(found);
        } // End of for profile.

        Ok(files)
    } // End of fn firefox_files.
} // End of impl WindowsStartupStore.

impl StartupStore for WindowsStartupStore {
    fn entries(&self, cancel: &CancelToken) -> Result<StartupListing, OsError> {
        let operation = OsOperation::ListStartupEntries;
        let mut listing = StartupListing::default();
        let mut any_read = false;

        for planned in self.planned_sources() {
            check_cancel(cancel, operation)?;

            let source: StartupSource = planned.source();

            match self.read_source(&planned, cancel) {
                Ok(outcome) => {
                    any_read = true;
                    listing.entries.extend(outcome.entries);
                    listing.issues.extend(
                        outcome
                            .problems
                            .into_iter()
                            .map(|error| StartupSourceIssue { source, error }),
                    );
                }
                Err(error) if error.is_cancelled() => return Err(error),
                Err(error) => listing.issues.push(StartupSourceIssue { source, error }),
            } // End of match read_source.
        } // End of for planned.

        if any_read {
            Ok(listing)
        } else {
            Err(first_issue_error(listing))
        } // End of if any_read.
    } // End of fn entries.

    fn read_approved(&self, slot: &ApprovedSlot) -> Result<Option<Vec<u8>>, OsError> {
        let operation = OsOperation::ReadStartupApproved;
        let base: &RegLocation = self.approved_base(slot.scope);
        let path: WideText = approved_path(base, slot.kind);
        let Some(key) = RegKey::open(base.hive, base.view, &path, RegAccess::Read, operation)?
        else {
            return Ok(None);
        }; // End of let-else key.
        let value: Option<RegValue> = key.value(&slot.value_name, operation)?;

        Ok(value.map(|found| found.data))
    } // End of fn read_approved.

    fn write_approved(&self, slot: &ApprovedSlot, value: Option<&[u8]>) -> Result<(), OsError> {
        let operation = OsOperation::WriteStartupApproved;
        let base: &RegLocation = &self.roots.user_approved;
        let path: WideText = approved_path(base, slot.kind);
        let target = OsTarget::Registry(key_display(base.hive, &path));
        let is_allowed: bool = is_approved_write_allowed(slot.scope, base);

        if !is_allowed {
            // Refused before any registry call (PLAN.md D.4): machine entries go through
            // Settings > Apps > Startup, and no other key than the user's StartupApproved key
            // (or a test key) is ever written, whatever `StartupRoots` says.
            return Err(OsError::new(operation, target, OsErrorKind::Unsupported));
        } // End of if not is_allowed.

        let opened: Option<RegKey> = RegKey::open(
            base.hive,
            base.view,
            &path,
            RegAccess::ReadWriteValues,
            operation,
        )?;
        let Some(key) = opened else {
            // The subkey is never created here.
            return Err(OsError::new(operation, target, OsErrorKind::NotFound));
        }; // End of let-else key.

        match value {
            Some(bytes) => key.set_binary(&slot.value_name, bytes, operation),
            None => key.delete_value(&slot.value_name, operation),
        } // End of match value.
    } // End of fn write_approved.

    fn browser_files(&self, cancel: &CancelToken) -> Result<Vec<BrowserProfileFile>, OsError> {
        let operation = OsOperation::ReadBrowserProfile;
        let local: PathBuf = resolve_folder(&self.roots.local_app_data, operation)?;
        let roaming: PathBuf = resolve_folder(&self.roots.roaming_app_data, operation)?;
        let mut files: Vec<BrowserProfileFile> =
            self.chromium_files(Browser::Chrome, &local.join(CHROME_USER_DATA), cancel)?;
        let edge: Vec<BrowserProfileFile> =
            self.chromium_files(Browser::Edge, &local.join(EDGE_USER_DATA), cancel)?;
        let firefox: Vec<BrowserProfileFile> =
            self.firefox_files(&roaming.join(FIREFOX_PROFILES), cancel)?;

        files.extend(edge);
        files.extend(firefox);
        Ok(files)
    } // End of fn browser_files.

    fn boot_events(
        &self,
        max_events: usize,
        cancel: &CancelToken,
    ) -> Result<Vec<BootEvent>, OsError> {
        crate::boot_events::read_boot_events(max_events, cancel)
    } // End of fn boot_events.
} // End of impl StartupStore for WindowsStartupStore.

/// One source [`StartupStore::entries`] reads.
#[derive(Debug)]
enum PlannedSource<'roots> {
    /// A Run or RunOnce key below `base`.
    Registry {
        /// The source label.
        source: StartupSource,
        /// The key holding `child`.
        base: &'roots RegLocation,
        /// `Run` or `RunOnce`.
        child: &'static str,
    },
    /// A Startup folder.
    Folder {
        /// The user's or the all-users folder.
        scope: StartupScope,
        /// Where the folder is.
        root: &'roots FolderRoot,
    },
} // End of enum PlannedSource.

impl PlannedSource<'_> {
    /// The source label.
    fn source(&self) -> StartupSource {
        match self {
            PlannedSource::Registry { source, .. } => *source,
            PlannedSource::Folder { scope, .. } => StartupSource::StartupFolder { scope: *scope },
        } // End of match self.
    } // End of fn source.
} // End of impl PlannedSource.

/// What one source produced.
#[derive(Debug)]
struct SourceOutcome {
    /// The entries read.
    entries: Vec<StartupEntry>,
    /// Single items that could not be read (the source itself was read).
    problems: Vec<OsError>,
} // End of struct SourceOutcome.

/// A location from a `&str` path.
fn location(hive: RegistryHive, view: RegistryView, path: &str) -> RegLocation {
    RegLocation {
        hive,
        view,
        path: WideText::from_str_units(path),
    }
} // End of fn location.

/// A native-view HKCU location at `path` (test roots).
fn location_units(path: WideText) -> RegLocation {
    RegLocation {
        hive: RegistryHive::CurrentUser,
        view: RegistryView::Native,
        path,
    }
} // End of fn location_units.

/// True when a `StartupApproved` write may go to `base`: user scope only, in HKCU, at the
/// user's real `StartupApproved` key (case-insensitive) or strictly below [`TEST_KEY_PREFIX`].
#[must_use]
pub fn is_approved_write_allowed(scope: StartupScope, base: &RegLocation) -> bool {
    let is_user_scope = scope == StartupScope::User;
    let is_user_hive = base.hive == RegistryHive::CurrentUser;
    let approved_key = WideText::from_str_units(APPROVED_KEY);
    let is_approved_key = base.path.eq_ignore_case(&approved_key);
    let is_known_key = is_approved_key || is_under_test_prefix(&base.path);

    is_user_scope && is_user_hive && is_known_key
} // End of fn is_approved_write_allowed.

/// True when `key` is strictly below [`TEST_KEY_PREFIX`] (case-insensitive) without NUL units.
#[must_use]
pub fn is_under_test_prefix(key: &WideText) -> bool {
    let prefix: Vec<u16> = TEST_KEY_PREFIX.encode_utf16().collect();
    let units: &[u16] = key.units();
    let is_longer = units.len() > prefix.len();
    let has_nul = units.contains(&0);
    let head: WideText = WideText::from_units(units.get(..prefix.len()).unwrap_or(units).to_vec());
    let starts_with_prefix = head.eq_ignore_case(&WideText::from_units(prefix));

    is_longer && !has_nul && starts_with_prefix
} // End of fn is_under_test_prefix.

/// `base\child` in exact UTF-16 units (no separator doubled, none added to an empty base).
#[must_use]
pub fn join_key(base: &WideText, child: &WideText) -> WideText {
    let base_units: &[u16] = base.units();
    let needs_separator = !base_units.is_empty() && base_units.last() != Some(&BACKSLASH);
    let mut units: Vec<u16> = Vec::with_capacity(base_units.len() + child.units().len() + 1);

    units.extend_from_slice(base_units);

    if needs_separator {
        units.push(BACKSLASH);
    } // End of if needs_separator.

    units.extend_from_slice(child.units());
    WideText::from_units(units)
} // End of fn join_key.

/// The `StartupApproved` subkey name of `kind`.
#[must_use]
pub fn approved_subkey(kind: ApprovedKind) -> &'static str {
    match kind {
        ApprovedKind::Run => "Run",
        ApprovedKind::Run32 => "Run32",
        ApprovedKind::StartupFolder => "StartupFolder",
    } // End of match kind.
} // End of fn approved_subkey.

/// The full path of the `StartupApproved\<kind>` key below `base`.
fn approved_path(base: &RegLocation, kind: ApprovedKind) -> WideText {
    join_key(&base.path, &WideText::from_str_units(approved_subkey(kind)))
} // End of fn approved_path.

/// The approval subkey of a source: `Run` for native Run values, `Run32` for 32-bit ones,
/// `StartupFolder` for folder files, none for RunOnce.
#[must_use]
pub fn approved_kind_of(source: StartupSource) -> Option<ApprovedKind> {
    match source {
        StartupSource::Run {
            view: RegistryView::Native,
            ..
        } => Some(ApprovedKind::Run),
        StartupSource::Run {
            view: RegistryView::Wow6432,
            ..
        } => Some(ApprovedKind::Run32),
        StartupSource::StartupFolder { .. } => Some(ApprovedKind::StartupFolder),
        StartupSource::RunOnce { .. } => None,
    } // End of match source.
} // End of fn approved_kind_of.

/// The scope of a source.
fn scope_of(source: StartupSource) -> StartupScope {
    match source {
        StartupSource::Run { scope, .. }
        | StartupSource::RunOnce { scope, .. }
        | StartupSource::StartupFolder { scope } => scope,
    } // End of match source.
} // End of fn scope_of.

/// Every value of a key (empty when the key is missing).
fn read_key_values(
    hive: RegistryHive,
    view: RegistryView,
    path: &WideText,
    operation: OsOperation,
) -> Result<Vec<(WideText, RegValue)>, OsError> {
    let opened: Option<RegKey> = RegKey::open(hive, view, path, RegAccess::Read, operation)?;

    match opened {
        Some(key) => key.values(operation),
        None => Ok(Vec::new()),
    } // End of match opened.
} // End of fn read_key_values.

/// The raw approval bytes stored for `name` (value names compare case-insensitively).
fn approval_for(approvals: &[(WideText, RegValue)], name: &WideText) -> Option<Vec<u8>> {
    approvals
        .iter()
        .find(|(value_name, _)| value_name.eq_ignore_case(name))
        .map(|(_, value)| value.data.clone())
} // End of fn approval_for.

/// The slot of `name` in `kind`, for `scope`.
fn slot_of(scope: StartupScope, kind: ApprovedKind, name: &WideText) -> ApprovedSlot {
    ApprovedSlot {
        scope,
        kind,
        value_name: name.clone(),
    }
} // End of fn slot_of.

/// One Run or RunOnce entry.
fn run_entry(
    source: StartupSource,
    name: WideText,
    value: &RegValue,
    approved_kind: Option<ApprovedKind>,
    approvals: &[(WideText, RegValue)],
) -> StartupEntry {
    let scope: StartupScope = scope_of(source);
    let approved_slot: Option<ApprovedSlot> = approved_kind.map(|kind| slot_of(scope, kind, &name));
    let approved: Option<Vec<u8>> = approval_for(approvals, &name);
    let command: Option<WideText> = value_text(value);

    StartupEntry {
        source,
        name,
        command,
        file_path: None,
        shortcut: None,
        approved_slot,
        approved,
    }
} // End of fn run_entry.

/// One Startup-folder entry.
fn folder_entry(
    scope: StartupScope,
    name: WideText,
    path: PathBuf,
    shortcut: Option<Vec<u8>>,
    approvals: &[(WideText, RegValue)],
) -> StartupEntry {
    let approved_slot: ApprovedSlot = slot_of(scope, ApprovedKind::StartupFolder, &name);
    let approved: Option<Vec<u8>> = approval_for(approvals, &name);

    StartupEntry {
        source: StartupSource::StartupFolder { scope },
        name,
        command: None,
        file_path: Some(path),
        shortcut,
        approved_slot: Some(approved_slot),
        approved,
    }
} // End of fn folder_entry.

/// The file name of a Startup-folder entry as exact UTF-16; `None` for folders and
/// `desktop.ini`, which are not startup items.
fn startup_file_name(file: &DirEntry) -> Option<WideText> {
    let is_folder = file
        .file_type()
        .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink());
    let file_name: OsString = file.file_name();
    let name: WideText = wide_text_of(&file_name);
    let is_desktop_ini = name.eq_ignore_case(&WideText::from("desktop.ini"));

    (!is_folder && !is_desktop_ini).then_some(name)
} // End of fn startup_file_name.

/// The bytes of a `.lnk` file (other files: `None`); a refused read is pushed to `problems`.
fn read_shortcut(name: &WideText, path: &Path, problems: &mut Vec<OsError>) -> Option<Vec<u8>> {
    let is_shortcut = has_lnk_extension(name);

    if !is_shortcut {
        return None;
    } // End of if not a shortcut.

    match read_capped(path, MAX_SHORTCUT_BYTES, OsOperation::ListStartupEntries) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            problems.push(error);
            None
        }
    } // End of match read_capped.
} // End of fn read_shortcut.

/// True when `name` ends in `.lnk` (case-insensitive).
#[must_use]
pub fn has_lnk_extension(name: &WideText) -> bool {
    let units: &[u16] = name.units();
    let suffix_start: usize = units.len().saturating_sub(4);
    let is_long_enough = units.len() > 4;
    let suffix = WideText::from_units(units.get(suffix_start..).unwrap_or_default().to_vec());

    is_long_enough && suffix.eq_ignore_case(&WideText::from(".lnk"))
} // End of fn has_lnk_extension.

/// `text` as exact UTF-16 units.
fn wide_text_of(text: &OsStr) -> WideText {
    WideText::from_units(text.encode_wide().collect())
} // End of fn wide_text_of.

/// The path of a folder root.
fn resolve_folder(root: &FolderRoot, operation: OsOperation) -> Result<PathBuf, OsError> {
    match root {
        FolderRoot::Path(path) => Ok(path.clone()),
        FolderRoot::Known(folder) => known_folder_path(&known_folder_id(*folder))
            .map_err(|error| from_windows(operation, OsTarget::System, &error)),
    } // End of match root.
} // End of fn resolve_folder.

/// The shell id of a known folder.
fn known_folder_id(folder: StartupKnownFolder) -> GUID {
    match folder {
        StartupKnownFolder::UserStartup => FOLDERID_Startup,
        StartupKnownFolder::CommonStartup => FOLDERID_CommonStartup,
        StartupKnownFolder::LocalAppData => FOLDERID_LocalAppData,
        StartupKnownFolder::RoamingAppData => FOLDERID_RoamingAppData,
    } // End of match folder.
} // End of fn known_folder_id.

/// The path of the shell known folder `id` for the current user.
fn known_folder_path(id: &GUID) -> windows::core::Result<PathBuf> {
    // SAFETY: `id` points to a GUID that outlives the call; no token means the current user;
    // the returned string is handed to `CoTaskString` right away, which frees it.
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }?;
    // SAFETY: `raw` was just allocated by the shell with `CoTaskMemAlloc` and is owned by
    // nothing else.
    let text: CoTaskString = unsafe { CoTaskString::new(raw) };

    Ok(PathBuf::from(text.to_os_string()))
} // End of fn known_folder_path.

/// The entries of `folder` (empty when it does not exist). A folder that is itself a reparse
/// point is refused (`ReparseNotFollowed`), so a junction is never followed.
fn list_folder(folder: &Path, operation: OsOperation) -> Result<Vec<DirEntry>, OsError> {
    let path_error = |error: std::io::Error| io_error(operation, folder, &error);
    let metadata = match std::fs::symlink_metadata(folder) {
        Ok(found) => found,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(path_error(error)),
    }; // End of match symlink_metadata.
    let attributes = FileAttributes(metadata.file_attributes());
    let is_reparse = attributes.is_reparse_point();

    if is_reparse {
        let target = OsTarget::Path(folder.to_path_buf());

        return Err(OsError::new(
            operation,
            target,
            OsErrorKind::ReparseNotFollowed,
        ));
    } // End of if is_reparse.

    let reader = std::fs::read_dir(folder).map_err(path_error)?;

    reader.map(|entry| entry.map_err(path_error)).collect()
} // End of fn list_folder.

/// The profile folders directly below `root`, skipping reparse points (empty when `root`
/// does not exist).
fn list_profile_dirs(root: &Path, operation: OsOperation) -> Result<Vec<PathBuf>, OsError> {
    let entries: Vec<DirEntry> = list_folder(root, operation)?;
    let profiles: Vec<PathBuf> = entries
        .into_iter()
        .filter(is_plain_folder)
        .map(|entry| entry.path())
        .collect();

    Ok(profiles)
} // End of fn list_profile_dirs.

/// True for a folder that is not a reparse point (read from the enumeration data, without
/// opening it).
fn is_plain_folder(entry: &DirEntry) -> bool {
    let attributes: Option<FileAttributes> = entry
        .metadata()
        .ok()
        .map(|metadata| FileAttributes(metadata.file_attributes()));

    attributes.is_some_and(|found| found.is_directory() && !found.is_reparse_point())
} // End of fn is_plain_folder.

/// One browser profile file, or `None` when it is absent, in use, a cloud placeholder, a
/// link or over [`MAX_BROWSER_FILE_BYTES`] (the trait has no per-file issue list; such a
/// profile simply lists no extensions).
fn profile_file(
    browser: Browser,
    profile: &Path,
    kind: BrowserFileKind,
    file_name: &str,
) -> Result<Option<BrowserProfileFile>, OsError> {
    let path: PathBuf = profile.join(file_name);
    let is_present = std::fs::symlink_metadata(&path).is_ok();

    if !is_present {
        return Ok(None);
    } // End of if not present.

    match read_capped(
        &path,
        MAX_BROWSER_FILE_BYTES,
        OsOperation::ReadBrowserProfile,
    ) {
        Ok(bytes) => Ok(Some(BrowserProfileFile {
            browser,
            profile_dir: profile.to_path_buf(),
            kind,
            bytes,
        })),
        Err(error) if is_skippable_file_error(error.kind()) => Ok(None),
        Err(error) => Err(error),
    } // End of match read_capped.
} // End of fn profile_file.

/// True for the read failures that skip one browser file instead of failing the listing.
#[must_use]
pub fn is_skippable_file_error(kind: OsErrorKind) -> bool {
    matches!(
        kind,
        OsErrorKind::NotFound
            | OsErrorKind::SharingViolation
            | OsErrorKind::CloudNotExpanded
            | OsErrorKind::ReparseNotFollowed
            | OsErrorKind::InvalidData
    )
} // End of fn is_skippable_file_error.

/// Reads a whole file of at most `cap` bytes through the content reader (read-only, no
/// hydration, links refused, last-access time frozen); `InvalidData` when it is larger.
fn read_capped(path: &Path, cap: usize, operation: OsOperation) -> Result<Vec<u8>, OsError> {
    let reader = WindowsContentReader::new();
    let mut handle: Box<dyn ContentHandle> = reader
        .open(path)
        .map_err(|error| retarget(&error, operation, path))?;
    let length: Option<usize> = usize::try_from(handle.size())
        .ok()
        .filter(|size| *size <= cap);
    let Some(length) = length else {
        let target = OsTarget::Path(path.to_path_buf());

        return Err(OsError::new(operation, target, OsErrorKind::InvalidData));
    }; // End of let-else length.
    let mut bytes: Vec<u8> = vec![0; length];
    let mut filled: usize = 0;

    loop {
        let rest: &mut [u8] = bytes.get_mut(filled..).unwrap_or_default();
        let is_full = rest.is_empty();

        if is_full {
            break;
        } // End of if is_full.

        let offset: u64 = u64::try_from(filled).unwrap_or(u64::MAX);
        let read: usize = handle
            .read_at(offset, rest)
            .map_err(|error| retarget(&error, operation, path))?;
        let is_end = read == 0;

        if is_end {
            break;
        } // End of if is_end.

        filled = filled.saturating_add(read);
    } // End of loop filled.

    bytes.truncate(filled);
    Ok(bytes)
} // End of fn read_capped.

/// `error` with `operation` and a path target, keeping its kind and code.
fn retarget(error: &OsError, operation: OsOperation, path: &Path) -> OsError {
    let target = OsTarget::Path(path.to_path_buf());
    let rebuilt = OsError::new(operation, target, error.kind());

    match error.code() {
        Some(code) => rebuilt.with_code(code),
        None => rebuilt,
    } // End of match code.
} // End of fn retarget.

/// An I/O error on `path` as an [`OsError`].
fn io_error(operation: OsOperation, path: &Path, error: &std::io::Error) -> OsError {
    let kind: OsErrorKind = match error.kind() {
        std::io::ErrorKind::NotFound => OsErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied => OsErrorKind::AccessDenied,
        _ => OsErrorKind::Other,
    }; // End of match kind.
    let target = OsTarget::Path(path.to_path_buf());
    let built = OsError::new(operation, target, kind);

    match error.raw_os_error() {
        Some(code) => built.with_code(code),
        None => built,
    } // End of match raw_os_error.
} // End of fn io_error.

/// `Cancelled` when `cancel` is set.
fn check_cancel(cancel: &CancelToken, operation: OsOperation) -> Result<(), OsError> {
    let is_cancelled = cancel.is_cancelled();

    if is_cancelled {
        Err(OsError::cancelled(operation, OsTarget::System))
    } else {
        Ok(())
    } // End of if is_cancelled.
} // End of fn check_cancel.

/// The error of the first failed source, for a listing where nothing could be read.
fn first_issue_error(listing: StartupListing) -> OsError {
    listing
        .issues
        .into_iter()
        .next()
        .map(|issue| issue.error)
        .unwrap_or_else(|| {
            OsError::new(
                OsOperation::ListStartupEntries,
                OsTarget::System,
                OsErrorKind::Other,
            )
        })
} // End of fn first_issue_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_key_adds_exactly_one_separator() {
        let base = WideText::from(r"Software\X");
        let trailing = WideText::from(r"Software\X\");
        let child = WideText::from("Run");

        assert_eq!(join_key(&base, &child), WideText::from(r"Software\X\Run"));
        assert_eq!(
            join_key(&trailing, &child),
            WideText::from(r"Software\X\Run")
        );
        assert_eq!(join_key(&WideText::from(""), &child), child);
    } // End of fn join_key_adds_exactly_one_separator.

    #[test]
    fn join_key_keeps_unpaired_surrogates() {
        let base = WideText::from_units(vec![0x41, 0xDC00]);
        let joined: WideText = join_key(&base, &WideText::from("B"));

        assert_eq!(joined.units(), &[0x41, 0xDC00, BACKSLASH, 0x42]);
    } // End of fn join_key_keeps_unpaired_surrogates.

    #[test]
    fn approved_kinds_follow_the_source() {
        let native = StartupSource::Run {
            scope: StartupScope::User,
            view: RegistryView::Native,
        };
        let wow = StartupSource::Run {
            scope: StartupScope::Machine,
            view: RegistryView::Wow6432,
        };
        let once = StartupSource::RunOnce {
            scope: StartupScope::User,
            view: RegistryView::Native,
        };
        let folder = StartupSource::StartupFolder {
            scope: StartupScope::User,
        };

        assert_eq!(approved_kind_of(native), Some(ApprovedKind::Run));
        assert_eq!(approved_kind_of(wow), Some(ApprovedKind::Run32));
        assert_eq!(approved_kind_of(once), None);
        assert_eq!(approved_kind_of(folder), Some(ApprovedKind::StartupFolder));
    } // End of fn approved_kinds_follow_the_source.

    #[test]
    fn test_roots_must_sit_below_the_candor_test_key() {
        let folder = Path::new(r"D:\CandorTestRoot\x");
        let good = WideText::from(r"software\candortest\p3-startup");
        let real = WideText::from(r"Software\Microsoft\Windows\CurrentVersion");
        let bare = WideText::from(r"Software\CandorTest\");
        let with_nul = WideText::from_units(vec![0x53, 0]);

        let roots = StartupRoots::under_test_key(&good, folder).unwrap();

        assert_eq!(roots.user_approved.hive, RegistryHive::CurrentUser);
        assert_eq!(
            roots.user_approved.path,
            WideText::from(r"software\candortest\p3-startup\User\Approved")
        );
        assert!(StartupRoots::under_test_key(&real, folder).is_err());
        assert!(StartupRoots::under_test_key(&bare, folder).is_err());
        assert!(!is_under_test_prefix(&with_nul));
    } // End of fn test_roots_must_sit_below_the_candor_test_key.

    #[test]
    fn real_roots_read_hklm_through_both_views_and_write_only_hkcu() {
        let roots = StartupRoots::real();

        assert_eq!(roots.machine_run.view, RegistryView::Native);
        assert_eq!(roots.machine_run32.view, RegistryView::Wow6432);
        assert_eq!(roots.user_approved.hive, RegistryHive::CurrentUser);
        assert_eq!(roots.machine_approved.hive, RegistryHive::LocalMachine);
    } // End of fn real_roots_read_hklm_through_both_views_and_write_only_hkcu.

    #[test]
    fn machine_scope_writes_are_refused_before_any_registry_call() {
        // Pure check: no real store is called, so a regression cannot reach HKLM.
        let roots = StartupRoots::real();

        assert!(!is_approved_write_allowed(
            StartupScope::Machine,
            &roots.user_approved
        ));
        assert!(!is_approved_write_allowed(
            StartupScope::Machine,
            &roots.machine_approved
        ));
    } // End of fn machine_scope_writes_are_refused_before_any_registry_call.

    #[test]
    fn user_approved_outside_hkcu_or_outside_the_approved_key_is_refused() {
        let mut in_hklm = StartupRoots::real().user_approved;
        let mut other_key = StartupRoots::real().user_approved;

        in_hklm.hive = RegistryHive::LocalMachine;
        other_key.path = WideText::from(r"Software\Microsoft\Windows\CurrentVersion\Run");

        assert!(!is_approved_write_allowed(StartupScope::User, &in_hklm));
        assert!(!is_approved_write_allowed(StartupScope::User, &other_key));
    } // End of fn user_approved_outside_hkcu_or_outside_the_approved_key_is_refused.

    #[test]
    fn the_user_approved_key_and_test_keys_may_be_written() {
        let real = StartupRoots::real().user_approved;
        let test_key = WideText::from(r"Software\CandorTest\unit");
        let test_roots =
            StartupRoots::under_test_key(&test_key, Path::new(r"D:\CandorTestRoot\x")).unwrap();
        let mut upper_case = real.clone();

        upper_case.path =
            WideText::from(r"SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\EXPLORER\STARTUPAPPROVED");

        assert!(is_approved_write_allowed(StartupScope::User, &real));
        assert!(is_approved_write_allowed(StartupScope::User, &upper_case));
        assert!(is_approved_write_allowed(
            StartupScope::User,
            &test_roots.user_approved
        ));
    } // End of fn the_user_approved_key_and_test_keys_may_be_written.

    #[test]
    fn lnk_extension_is_case_insensitive_and_needs_a_name() {
        assert!(has_lnk_extension(&WideText::from("App.LNK")));
        assert!(!has_lnk_extension(&WideText::from(".lnk")));
        assert!(!has_lnk_extension(&WideText::from("app.exe")));
        assert!(!has_lnk_extension(&WideText::from("lnk")));
    } // End of fn lnk_extension_is_case_insensitive_and_needs_a_name.

    #[test]
    fn approvals_match_value_names_case_insensitively() {
        let approvals: Vec<(WideText, RegValue)> = vec![(
            WideText::from("OneDrive"),
            RegValue {
                kind: 3,
                data: vec![2, 0, 0, 0],
            },
        )];

        assert_eq!(
            approval_for(&approvals, &WideText::from("onedrive")),
            Some(vec![2, 0, 0, 0])
        );
        assert_eq!(approval_for(&approvals, &WideText::from("Teams")), None);
    } // End of fn approvals_match_value_names_case_insensitively.

    #[test]
    fn skippable_file_errors_do_not_include_access_denied() {
        assert!(is_skippable_file_error(OsErrorKind::CloudNotExpanded));
        assert!(is_skippable_file_error(OsErrorKind::InvalidData));
        assert!(!is_skippable_file_error(OsErrorKind::AccessDenied));
        assert!(!is_skippable_file_error(OsErrorKind::Other));
    } // End of fn skippable_file_errors_do_not_include_access_denied.
} // End of mod tests.
