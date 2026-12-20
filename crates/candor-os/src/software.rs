//! OS-neutral trait and types for installed software (PLAN.md part E).
//!
//! [`InstalledSoftware`] reads the `Uninstall` registry keys, the MSI product list, the AppX
//! packages of the current user and the UserAssist values, and starts a program's own
//! uninstaller. Raw values stay raw: install dates as stored, sizes in the installer's units,
//! UserAssist names ROT13-encoded and their data as bytes; `candor-core` interprets them with
//! the parsers in `candor-fs-parsers`.
//!
//! Contract: reads change nothing; [`InstalledSoftware::run_uninstaller`] is the only side
//! effect, starts the program without elevation (the uninstaller may elevate itself) and never
//! passes anything through a shell.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::OsError;
use crate::startup::RegistryView;
use crate::wide_text::WideText;

/// A registry hive holding `Uninstall` keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryHive {
    /// HKEY_CURRENT_USER.
    CurrentUser,
    /// HKEY_LOCAL_MACHINE.
    LocalMachine,
} // End of enum RegistryHive.

/// One `...\CurrentVersion\Uninstall\<key>` subkey, values as stored.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UninstallEntry {
    /// The hive.
    pub hive: Option<RegistryHive>,
    /// The view.
    pub view: Option<RegistryView>,
    /// The subkey name (a product code for MSI products).
    pub key_name: WideText,
    /// `DisplayName`.
    pub display_name: Option<WideText>,
    /// `Publisher`.
    pub publisher: Option<WideText>,
    /// `DisplayVersion`.
    pub display_version: Option<WideText>,
    /// `InstallLocation`.
    pub install_location: Option<PathBuf>,
    /// `InstallDate` as stored (usually `YYYYMMDD`; for MSI the last servicing time).
    pub install_date: Option<WideText>,
    /// `EstimatedSize` as stored (units not documented; believed KiB, unverified).
    pub estimated_size: Option<u32>,
    /// `UninstallString`, unexpanded.
    pub uninstall_string: Option<WideText>,
    /// `QuietUninstallString`, unexpanded.
    pub quiet_uninstall_string: Option<WideText>,
    /// `SystemComponent` = 1.
    pub system_component: bool,
    /// `WindowsInstaller` = 1.
    pub windows_installer: bool,
    /// `ParentKeyName` (updates and add-ons name their parent here).
    pub parent_key_name: Option<WideText>,
} // End of struct UninstallEntry.

/// Where an MSI product is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MsiContext {
    /// Per-user, managed.
    UserManaged,
    /// Per-user, unmanaged.
    UserUnmanaged,
    /// Per-machine.
    Machine,
} // End of enum MsiContext.

/// One MSI product (`MsiEnumProductsEx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsiProduct {
    /// The product code, `{GUID}` in upper case.
    pub product_code: String,
    /// The context.
    pub context: MsiContext,
    /// `INSTALLPROPERTY_PRODUCTNAME`.
    pub name: Option<WideText>,
    /// `INSTALLPROPERTY_VERSIONSTRING`.
    pub version: Option<WideText>,
    /// `INSTALLPROPERTY_INSTALLLOCATION`.
    pub install_location: Option<PathBuf>,
    /// True when advertised, not installed.
    pub advertised: bool,
} // End of struct MsiProduct.

/// One AppX or MSIX package of the current user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppxPackage {
    /// `Package.Id.FullName`.
    pub full_name: WideText,
    /// `Package.Id.FamilyName`.
    pub family_name: WideText,
    /// `Package.DisplayName`.
    pub display_name: Option<WideText>,
    /// `Package.PublisherDisplayName`.
    pub publisher: Option<WideText>,
    /// `Package.InstalledLocation`.
    pub install_location: Option<PathBuf>,
    /// `Package.IsFramework`.
    pub is_framework: bool,
} // End of struct AppxPackage.

/// One UserAssist value, raw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAssistValue {
    /// The `{GUID}` subkey under `UserAssist`.
    pub key_guid: WideText,
    /// The value name, ROT13-encoded as stored.
    pub encoded_name: WideText,
    /// The value data.
    pub data: Vec<u8>,
} // End of struct UserAssistValue.

/// How an uninstaller is started; never through a shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UninstallCommand {
    /// The program's own `UninstallString`, split into its program and its argument tail.
    Program {
        /// The program's absolute path.
        program: PathBuf,
        /// The argument tail, passed verbatim.
        arguments: WideText,
    },
    /// `System32\msiexec.exe /x {ProductCode}`.
    Msi {
        /// The product code, `{GUID}`.
        product_code: String,
    },
} // End of enum UninstallCommand.

/// What an uninstaller returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallerExit {
    /// The process exit code.
    pub exit_code: u32,
} // End of struct UninstallerExit.

/// Installed programs, MSI products, AppX packages, UserAssist and the uninstaller.
pub trait InstalledSoftware: Send + Sync {
    /// Lists the `Uninstall` subkeys of one hive and view.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListInstalledSoftware`; a missing key is an empty list.
    fn uninstall_entries(
        &self,
        hive: RegistryHive,
        view: RegistryView,
    ) -> Result<Vec<UninstallEntry>, OsError>;

    /// Lists the MSI products in every context readable without admin.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListInstalledSoftware`.
    fn msi_products(&self, cancel: &CancelToken) -> Result<Vec<MsiProduct>, OsError>;

    /// Lists the current user's AppX and MSIX packages.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListInstalledSoftware`.
    fn appx_packages(&self, cancel: &CancelToken) -> Result<Vec<AppxPackage>, OsError>;

    /// Reads every UserAssist value of the current user.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadUserAssist`.
    fn user_assist(&self) -> Result<Vec<UserAssistValue>, OsError>;

    /// Starts the uninstaller and waits for it to exit (or for `cancel`, which stops waiting
    /// but does not kill the uninstaller).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `StartUninstaller`.
    fn run_uninstaller(
        &self,
        command: &UninstallCommand,
        cancel: &CancelToken,
    ) -> Result<UninstallerExit, OsError>;
} // End of trait InstalledSoftware.
