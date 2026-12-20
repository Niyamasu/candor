//! In-memory fake of the part E trait: [`FakeInstalledSoftware`].
//!
//! It never starts a process: an uninstall is recorded, answers with the scripted exit code,
//! and (when scripted) removes the program's entries, as a real uninstaller would.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{
    AppxPackage, CancelToken, InstalledSoftware, MsiProduct, OsError, OsErrorKind, OsOperation,
    OsTarget, RegistryHive, RegistryView, UninstallCommand, UninstallEntry, UninstallerExit,
    UserAssistValue, WideText,
};

/// Locks `mutex`, keeping the data after a panic in another test thread.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
} // End of fn lock.

/// The state of [`FakeInstalledSoftware`].
#[derive(Debug, Default)]
struct SoftwareState {
    entries: BTreeMap<(RegistryHive, RegistryView), Vec<UninstallEntry>>,
    msi: Vec<MsiProduct>,
    appx: Vec<AppxPackage>,
    user_assist: Vec<UserAssistValue>,
    exit_code: u32,
    removes_on_uninstall: BTreeSet<WideText>,
    runs: Vec<UninstallCommand>,
    msi_failure: Option<OsErrorKind>,
} // End of struct SoftwareState.

/// A scripted [`InstalledSoftware`].
#[derive(Debug, Default)]
pub struct FakeInstalledSoftware {
    state: Mutex<SoftwareState>,
} // End of struct FakeInstalledSoftware.

impl FakeInstalledSoftware {
    /// An empty source whose uninstallers exit with 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds an `Uninstall` entry under its hive and view (both must be set).
    #[must_use]
    pub fn with_entry(self, entry: UninstallEntry) -> Self {
        let key: (RegistryHive, RegistryView) = (
            entry.hive.unwrap_or(RegistryHive::LocalMachine),
            entry.view.unwrap_or(RegistryView::Native),
        );

        lock(&self.state)
            .entries
            .entry(key)
            .or_default()
            .push(entry);
        self
    } // End of fn with_entry.

    /// Adds an MSI product.
    #[must_use]
    pub fn with_msi(self, product: MsiProduct) -> Self {
        lock(&self.state).msi.push(product);
        self
    } // End of fn with_msi.

    /// Adds an AppX package.
    #[must_use]
    pub fn with_appx(self, package: AppxPackage) -> Self {
        lock(&self.state).appx.push(package);
        self
    } // End of fn with_appx.

    /// Adds a UserAssist value.
    #[must_use]
    pub fn with_user_assist(self, value: UserAssistValue) -> Self {
        lock(&self.state).user_assist.push(value);
        self
    } // End of fn with_user_assist.

    /// Sets the exit code every uninstaller returns.
    #[must_use]
    pub fn with_exit_code(self, exit_code: u32) -> Self {
        lock(&self.state).exit_code = exit_code;
        self
    } // End of fn with_exit_code.

    /// Makes the next uninstall remove the entries whose key name is `key_name`.
    #[must_use]
    pub fn removing_on_uninstall(self, key_name: WideText) -> Self {
        lock(&self.state).removes_on_uninstall.insert(key_name);
        self
    } // End of fn removing_on_uninstall.

    /// Makes [`InstalledSoftware::msi_products`] fail with `kind` (a source that cannot be
    /// read becomes a limitation in the inventory).
    #[must_use]
    pub fn failing_msi(self, kind: OsErrorKind) -> Self {
        lock(&self.state).msi_failure = Some(kind);
        self
    } // End of fn failing_msi.

    /// Every uninstaller "started", in order.
    #[must_use]
    pub fn runs(&self) -> Vec<UninstallCommand> {
        lock(&self.state).runs.clone()
    } // End of fn runs.
} // End of impl FakeInstalledSoftware.

impl InstalledSoftware for FakeInstalledSoftware {
    fn uninstall_entries(
        &self,
        hive: RegistryHive,
        view: RegistryView,
    ) -> Result<Vec<UninstallEntry>, OsError> {
        let state = lock(&self.state);

        Ok(state
            .entries
            .get(&(hive, view))
            .cloned()
            .unwrap_or_default())
    } // End of fn uninstall_entries.

    fn msi_products(&self, _cancel: &CancelToken) -> Result<Vec<MsiProduct>, OsError> {
        let state = lock(&self.state);

        if let Some(kind) = state.msi_failure {
            return Err(OsError::new(
                OsOperation::ListInstalledSoftware,
                OsTarget::System,
                kind,
            ));
        } // End of if let kind.

        Ok(state.msi.clone())
    } // End of fn msi_products.

    fn appx_packages(&self, _cancel: &CancelToken) -> Result<Vec<AppxPackage>, OsError> {
        Ok(lock(&self.state).appx.clone())
    } // End of fn appx_packages.

    fn user_assist(&self) -> Result<Vec<UserAssistValue>, OsError> {
        Ok(lock(&self.state).user_assist.clone())
    } // End of fn user_assist.

    fn run_uninstaller(
        &self,
        command: &UninstallCommand,
        cancel: &CancelToken,
    ) -> Result<UninstallerExit, OsError> {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            return Err(OsError::cancelled(
                OsOperation::StartUninstaller,
                OsTarget::System,
            ));
        } // End of if is_cancelled.

        let mut state = lock(&self.state);
        let removed: BTreeSet<WideText> = std::mem::take(&mut state.removes_on_uninstall);

        for entries in state.entries.values_mut() {
            entries.retain(|entry| !removed.contains(&entry.key_name));
        } // End of for entries.

        state.runs.push(command.clone());

        let has_program_path = match command {
            UninstallCommand::Program { program, .. } => program.is_absolute(),
            UninstallCommand::Msi { product_code } => !product_code.is_empty(),
        };

        if has_program_path {
            Ok(UninstallerExit {
                exit_code: state.exit_code,
            })
        } else {
            Err(OsError::new(
                OsOperation::StartUninstaller,
                OsTarget::System,
                OsErrorKind::NotFound,
            ))
        } // End of if has_program_path.
    } // End of fn run_uninstaller.
} // End of impl InstalledSoftware for FakeInstalledSoftware.
