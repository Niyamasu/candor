//! The software inventory's types: one [`InstalledProgram`] per visible product, each size,
//! date and last-use value labelled with how much it can be trusted (PLAN.md E.1).

use std::fmt;
use std::path::PathBuf;

use candor_os::{
    FileTime, Limitation, MsiContext, RegistryHive, RegistryView, UninstallCommand, WideText,
};
use serde::{Deserialize, Serialize};

/// A stable identifier of one program in an inventory: `uninstall/<hive>/<view>/<key>`,
/// `msi/<product code>` or `appx/<family name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProgramId(pub String);

impl fmt::Display for ProgramId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    } // End of fn fmt.
} // End of impl fmt::Display for ProgramId.

/// An OS path serialized losslessly (a string when valid Unicode, raw units otherwise).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WidePath(#[serde(with = "crate::cleaning::wide_path")] pub PathBuf);

/// Where a program record came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum ProgramSource {
    /// An `Uninstall` subkey.
    Registry {
        /// The hive.
        hive: RegistryHive,
        /// The registry view.
        view: RegistryView,
        /// The subkey name (for MSI products, the product code).
        #[serde(with = "super::wide_serde")]
        key_name: WideText,
    },
    /// An MSI product with no `Uninstall` subkey of its own.
    Msi {
        /// The installation context.
        context: MsiContext,
    },
    /// An AppX or MSIX package of the current user.
    Appx {
        /// The package family name.
        #[serde(with = "super::wide_serde")]
        family_name: WideText,
        /// The package full name.
        #[serde(with = "super::wide_serde")]
        full_name: WideText,
    },
} // End of enum ProgramSource.

/// What a recorded install date means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallDateMeaning {
    /// The date the installer wrote as its install date.
    Installed,
    /// For MSI products Windows Installer rewrites `InstallDate` on every servicing (repair,
    /// patch), so the date is the last servicing time, not the first install.
    LastServicing,
} // End of enum InstallDateMeaning.

/// The `InstallDate` value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum InstallDateValue {
    /// A valid `YYYYMMDD` date.
    Date {
        /// The year.
        year: u16,
        /// The month, 1 to 12.
        month: u8,
        /// The day of the month.
        day: u8,
        /// What the date means.
        meaning: InstallDateMeaning,
    },
    /// A value that is not a valid `YYYYMMDD` date, shown as written (display text).
    Unparsed {
        /// The value as text.
        raw: String,
    },
    /// No value.
    NotRecorded,
} // End of enum InstallDateValue.

/// The unit an `EstimatedSize` value is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportedUnit {
    /// Kibibytes, by convention; Microsoft's `Uninstall` key page does not state the unit, so
    /// the conversion is shown as unverified.
    KibibytesUnverified,
} // End of enum ReportedUnit.

/// The size the installer wrote (`EstimatedSize`), labelled "reported by installer".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ReportedSize {
    /// A value was written.
    Reported {
        /// The value as stored.
        raw: u32,
        /// The value converted with `unit`.
        bytes: u64,
        /// The unit assumed.
        unit: ReportedUnit,
    },
    /// No `EstimatedSize` value.
    NotReported,
} // End of enum ReportedSize.

impl ReportedSize {
    /// The size in bytes, when reported.
    #[must_use]
    pub fn bytes(&self) -> Option<u64> {
        match self {
            Self::Reported { bytes, .. } => Some(*bytes),
            Self::NotReported => None,
        } // End of match self.
    } // End of fn bytes.
} // End of impl ReportedSize.

/// Why a program's folder was not measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnmeasuredReason {
    /// The program records no install location.
    NoLocation,
    /// The install location is a volume root, a relative or device path, or a shared or
    /// system folder (anything under Windows, Program Files itself, Common Files,
    /// ProgramData, a profile or its AppData folders), which would not measure the program
    /// alone.
    NotAProgramFolder,
    /// The install location could not be read.
    Unreadable,
} // End of enum UnmeasuredReason.

/// The size Candor measured with its own scanner on the install location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum MeasuredSize {
    /// The folder was scanned.
    Measured {
        /// The sum of logical sizes.
        logical_bytes: u64,
        /// The sum of allocated sizes (a file with unknown allocation counts its logical
        /// size).
        allocated_bytes: u64,
        /// False when some folder inside could not be read, so the numbers are a lower bound.
        complete: bool,
    },
    /// Not measured.
    Unknown {
        /// Why.
        reason: UnmeasuredReason,
    },
} // End of enum MeasuredSize.

impl MeasuredSize {
    /// The allocated bytes, when measured.
    #[must_use]
    pub fn allocated_bytes(&self) -> Option<u64> {
        match self {
            Self::Measured {
                allocated_bytes, ..
            } => Some(*allocated_bytes),
            Self::Unknown { .. } => None,
        } // End of match self.
    } // End of fn allocated_bytes.
} // End of impl MeasuredSize.

/// The last time a program was seen used; weak evidence, never a reason to uninstall alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum LastUse {
    /// UserAssist names a program file of this product (approximate: Windows 10+ records
    /// entries without execution and does not count command-line launches).
    Approximate {
        /// The newest recorded run time.
        last_run: FileTime,
        /// The run counts of the matching entries, added.
        run_count: u32,
    },
    /// No evidence.
    Unknown,
} // End of enum LastUse.

/// Why Candor cannot start a program's uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UninstallBlock {
    /// No `UninstallString` and no MSI product code.
    NoCommand,
    /// The `UninstallString` could not be split.
    Unparsed,
    /// The program is not an absolute path after expanding environment variables.
    NotAbsolute,
    /// The command starts `rundll32`, a script host or a shell, which Candor never runs.
    ScriptHost,
} // End of enum UninstallBlock.

/// How a program is uninstalled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "kebab-case")]
pub enum UninstallRoute {
    /// The program's own uninstaller, started as a process (never through a shell).
    Command {
        /// The command.
        command: UninstallCommand,
    },
    /// AppX and MSIX packages: open Settings > Apps; Candor starts no command.
    OpenSettingsApps,
    /// Candor cannot start the uninstaller.
    Unavailable {
        /// Why.
        reason: UninstallBlock,
    },
} // End of enum UninstallRoute.

/// One visible installed program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledProgram {
    /// The identifier.
    pub id: ProgramId,
    /// The display name (the key or package name when none is recorded).
    #[serde(with = "super::wide_serde")]
    pub name: WideText,
    /// The publisher.
    #[serde(with = "super::wide_serde::option")]
    pub publisher: Option<WideText>,
    /// The version.
    #[serde(with = "super::wide_serde::option")]
    pub version: Option<WideText>,
    /// Where the record came from.
    pub source: ProgramSource,
    /// The MSI product code, when the product is a Windows Installer product.
    pub product_code: Option<String>,
    /// The install location.
    pub install_location: Option<WidePath>,
    /// The install date (for MSI, the last servicing time).
    pub install_date: InstallDateValue,
    /// The installer's own size figure.
    pub reported_size: ReportedSize,
    /// Candor's measurement of the install location.
    pub measured_size: MeasuredSize,
    /// The last use seen (approximate) or Unknown.
    pub last_use: LastUse,
    /// How it is uninstalled.
    pub uninstall: UninstallRoute,
} // End of struct InstalledProgram.

/// Entries read but not listed, counted so the list's completeness is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HiddenCounts {
    /// `SystemComponent = 1` entries.
    pub system_components: u64,
    /// Entries with `ParentKeyName` (updates and patches of another product).
    pub child_entries: u64,
    /// Entries without a display name.
    pub unnamed: u64,
    /// AppX framework packages.
    pub frameworks: u64,
    /// MSI products also listed through their `Uninstall` subkey.
    pub msi_cross_checked: u64,
} // End of struct HiddenCounts.

/// The merged inventory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareInventory {
    /// When it was taken.
    pub taken_at: FileTime,
    /// Every visible program, sorted by name.
    pub programs: Vec<InstalledProgram>,
    /// What was read but not listed.
    pub hidden: HiddenCounts,
    /// What could not be read.
    pub limitations: Vec<Limitation>,
} // End of struct SoftwareInventory.

impl SoftwareInventory {
    /// The program with `id`, if listed.
    #[must_use]
    pub fn program(&self, id: &ProgramId) -> Option<&InstalledProgram> {
        self.programs.iter().find(|program| program.id == *id)
    } // End of fn program.
} // End of impl SoftwareInventory.
