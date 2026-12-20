//! [`WindowsInstalledSoftware`]: the `Uninstall` keys (HKLM native and `WOW6432Node`, HKCU),
//! `MsiEnumProductsExW` and `MsiGetProductInfoExW`, `PackageManager.FindPackagesForUser("")`
//! for the current user's packages, the UserAssist values, and the uninstaller start
//! (`ShellExecuteExW` with the `open` verb and `SEE_MASK_NOCLOSEPROCESS`, so an uninstaller that
//! asks for elevation raises its own prompt; Candor never uses `runas`).
//!
//! Reads change nothing. MSI products are enumerated for the current user's SID only (every
//! context: user-managed, user-unmanaged and machine), which needs no admin; the product codes
//! are collected first and described afterwards, so no MSI query runs inside the enumeration.
//! An uninstaller is started only from an existing `.exe` at an absolute path on a local drive
//! (checked on the path as given and on its final path, so a link cannot lead to a share or to
//! a script), or as `%SystemRoot%\System32\msiexec.exe /x {ProductCode}` after the product
//! code's shape is checked; any other file type (`.cmd`, `.bat`, `.vbs`, `.reg`, `.lnk`, ...)
//! is refused, because `open` would run it through its association. Arguments are passed
//! verbatim, never through a shell. Cancelling stops the wait and leaves the uninstaller
//! running. When `ShellExecuteExW` succeeds without a process handle, the program may have
//! started; that is reported as `Other` (not `Unsupported`), since nothing can be awaited.
//!
//! An `Uninstall` subkey that cannot be opened or read is skipped rather than failing the
//! whole list; [`InstalledSoftware::uninstall_entries`] has no per-entry issue list, so the
//! skip is not reported.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf, Prefix};

use candor_os::{
    AppxPackage, CancelToken, InstalledSoftware, MsiContext, MsiProduct, OsError, OsErrorKind,
    OsOperation, OsTarget, RegistryHive, RegistryView, UninstallCommand, UninstallEntry,
    UninstallerExit, UserAssistValue, WideText,
};
use windows::ApplicationModel::Package;
use windows::Management::Deployment::PackageManager;
use windows::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    INSTALLPROPERTY_INSTALLLOCATION, INSTALLPROPERTY_PRODUCTNAME, INSTALLPROPERTY_PRODUCTSTATE,
    INSTALLPROPERTY_VERSIONSTRING, MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_ALL,
    MSIINSTALLCONTEXT_MACHINE, MSIINSTALLCONTEXT_USERMANAGED, MSIINSTALLCONTEXT_USERUNMANAGED,
    MsiEnumProductsExW, MsiGetProductInfoExW,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

use crate::com::ComApartment;
use crate::error::{from_win32, from_windows};
use crate::handle::OwnedHandle;
use crate::identity::final_path_of;
use crate::registry::{RegAccess, RegKey, RegValue, value_dword, value_text};
use crate::walker::open_handle;
use crate::wide::to_wide_nul;

/// The `Uninstall` key under the hive's `SOFTWARE` (the view picks `WOW6432Node`).
const UNINSTALL_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// The UserAssist key of the current user.
const USER_ASSIST_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// The subkey of each UserAssist `{GUID}` that holds the values.
const USER_ASSIST_COUNT: &str = "Count";

/// The most MSI products enumerated.
const MAX_MSI_PRODUCTS: u32 = 100_000;

/// The most AppX packages listed.
const MAX_APPX_PACKAGES: usize = 100_000;

/// The first buffer for an MSI property, in UTF-16 units.
const MSI_PROPERTY_UNITS: u32 = 260;

/// The largest MSI property accepted, in UTF-16 units.
const MAX_MSI_PROPERTY_UNITS: u32 = 32_768;

/// A product code `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` in UTF-16 units, without NUL.
const PRODUCT_CODE_UNITS: usize = 38;

/// Where the hyphens of a braced GUID sit.
const GUID_HYPHENS: [usize; 4] = [9, 14, 19, 24];

/// How long one wait for the uninstaller lasts before the cancel token is checked again.
const WAIT_POLL_MILLISECONDS: u32 = 250;

/// The `ProductState` value of an advertised product.
const MSI_STATE_ADVERTISED: &str = "1";

/// `ERROR_SUCCESS`.
const ERROR_SUCCESS: u32 = 0;
/// `ERROR_MORE_DATA`.
const ERROR_MORE_DATA: u32 = 234;
/// `ERROR_NO_MORE_ITEMS`.
const ERROR_NO_MORE_ITEMS: u32 = 259;
/// `ERROR_UNKNOWN_PRODUCT`.
const ERROR_UNKNOWN_PRODUCT: u32 = 1605;
/// `ERROR_UNKNOWN_PROPERTY`.
const ERROR_UNKNOWN_PROPERTY: u32 = 1608;

/// `REG_DWORD` value 1 marks `SystemComponent` and `WindowsInstaller`.
const FLAG_SET: u32 = 1;

/// The Windows installed-software source.
#[derive(Debug, Clone, Default)]
pub struct WindowsInstalledSoftware;

impl WindowsInstalledSoftware {
    /// A source over the real registry, MSI database and package manager.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsInstalledSoftware.

impl InstalledSoftware for WindowsInstalledSoftware {
    fn uninstall_entries(
        &self,
        hive: RegistryHive,
        view: RegistryView,
    ) -> Result<Vec<UninstallEntry>, OsError> {
        read_uninstall_entries(hive, view)
    } // End of fn uninstall_entries.

    fn msi_products(&self, cancel: &CancelToken) -> Result<Vec<MsiProduct>, OsError> {
        list_msi_products(cancel)
    } // End of fn msi_products.

    fn appx_packages(&self, cancel: &CancelToken) -> Result<Vec<AppxPackage>, OsError> {
        list_appx_packages(cancel)
    } // End of fn appx_packages.

    fn user_assist(&self) -> Result<Vec<UserAssistValue>, OsError> {
        read_user_assist()
    } // End of fn user_assist.

    fn run_uninstaller(
        &self,
        command: &UninstallCommand,
        cancel: &CancelToken,
    ) -> Result<UninstallerExit, OsError> {
        let launch: Launch = resolve_launch(command)?;
        let process: OwnedHandle = shell_open(&launch)?;
        let exit_code: u32 = wait_for_exit(&process, cancel, &launch.program)?;

        Ok(UninstallerExit { exit_code })
    } // End of fn run_uninstaller.
} // End of impl InstalledSoftware for WindowsInstalledSoftware.

/// Reads every `Uninstall` subkey of one hive and view; a missing key is an empty list. A
/// subkey removed while reading, or one that cannot be opened or read (access denied, an
/// oversized value), is skipped so one bad entry does not fail the whole inventory; the
/// listing is report-only, so a skipped entry is never acted on.
fn read_uninstall_entries(
    hive: RegistryHive,
    view: RegistryView,
) -> Result<Vec<UninstallEntry>, OsError> {
    let operation = OsOperation::ListInstalledSoftware;
    let root_path = WideText::from_str_units(UNINSTALL_PATH);
    let Some(root) = RegKey::open(hive, view, &root_path, RegAccess::Read, operation)? else {
        return Ok(Vec::new());
    }; // End of let-else root.
    let names: Vec<WideText> = root.subkey_names(operation)?;
    let mut entries: Vec<UninstallEntry> = Vec::with_capacity(names.len());

    for name in names {
        let read: Option<UninstallEntry> = read_one_entry(hive, view, &root_path, name);

        entries.extend(read);
    } // End of for name.

    Ok(entries)
} // End of fn read_uninstall_entries.

/// Reads one `Uninstall` subkey; `None` when it is gone or cannot be opened or read.
fn read_one_entry(
    hive: RegistryHive,
    view: RegistryView,
    root_path: &WideText,
    name: WideText,
) -> Option<UninstallEntry> {
    let operation = OsOperation::ListInstalledSoftware;
    let path: WideText = child_path(root_path, name.units());
    // The reason is not kept: the trait has no per-entry issue list (see the module docs).
    let key: RegKey = RegKey::open(hive, view, &path, RegAccess::Read, operation).ok()??;
    let values: Vec<(WideText, RegValue)> = key.values(operation).ok()?;

    Some(entry_from_values(hive, view, name, &values))
} // End of fn read_one_entry.

/// Builds one entry from a subkey's raw values (names compared case-insensitively).
#[must_use]
pub fn entry_from_values(
    hive: RegistryHive,
    view: RegistryView,
    key_name: WideText,
    values: &[(WideText, RegValue)],
) -> UninstallEntry {
    let install_location: Option<PathBuf> =
        text_value(values, "InstallLocation").map(|text| PathBuf::from(text.to_os_string()));

    UninstallEntry {
        hive: Some(hive),
        view: Some(view),
        key_name,
        display_name: text_value(values, "DisplayName"),
        publisher: text_value(values, "Publisher"),
        display_version: text_value(values, "DisplayVersion"),
        install_location,
        install_date: text_value(values, "InstallDate"),
        estimated_size: dword_value(values, "EstimatedSize"),
        uninstall_string: text_value(values, "UninstallString"),
        quiet_uninstall_string: text_value(values, "QuietUninstallString"),
        system_component: dword_value(values, "SystemComponent") == Some(FLAG_SET),
        windows_installer: dword_value(values, "WindowsInstaller") == Some(FLAG_SET),
        parent_key_name: text_value(values, "ParentKeyName"),
    }
} // End of fn entry_from_values.

/// The named value, compared case-insensitively as Windows does.
fn find_value<'a>(values: &'a [(WideText, RegValue)], name: &str) -> Option<&'a RegValue> {
    let wanted = WideText::from_str_units(name);

    values
        .iter()
        .find(|(value_name, _)| value_name.eq_ignore_case(&wanted))
        .map(|(_, value)| value)
} // End of fn find_value.

/// A string value's text; `None` when absent, not a string or empty.
fn text_value(values: &[(WideText, RegValue)], name: &str) -> Option<WideText> {
    find_value(values, name)
        .and_then(value_text)
        .filter(|text| !text.is_empty())
} // End of fn text_value.

/// A `REG_DWORD` value; `None` when absent or of another type.
fn dword_value(values: &[(WideText, RegValue)], name: &str) -> Option<u32> {
    find_value(values, name).and_then(value_dword)
} // End of fn dword_value.

/// `parent\child` in UTF-16 units.
fn child_path(parent: &WideText, child: &[u16]) -> WideText {
    let mut units: Vec<u16> = Vec::with_capacity(parent.units().len() + 1 + child.len());

    units.extend_from_slice(parent.units());
    units.push(u16::from(b'\\'));
    units.extend_from_slice(child);

    WideText::from_units(units)
} // End of fn child_path.

/// Reads every value under `UserAssist\{GUID}\Count` of the current user.
fn read_user_assist() -> Result<Vec<UserAssistValue>, OsError> {
    let operation = OsOperation::ReadUserAssist;
    let root_path = WideText::from_str_units(USER_ASSIST_PATH);
    let hive = RegistryHive::CurrentUser;
    let view = RegistryView::Native;
    let Some(root) = RegKey::open(hive, view, &root_path, RegAccess::Read, operation)? else {
        return Ok(Vec::new());
    }; // End of let-else root.
    let count_name: Vec<u16> = USER_ASSIST_COUNT.encode_utf16().collect();
    let mut found: Vec<UserAssistValue> = Vec::new();

    for guid in root.subkey_names(operation)? {
        let guid_path: WideText = child_path(&root_path, guid.units());
        let count_path: WideText = child_path(&guid_path, &count_name);
        let Some(count) = RegKey::open(hive, view, &count_path, RegAccess::Read, operation)? else {
            continue;
        }; // End of let-else count.

        for (encoded_name, value) in count.values(operation)? {
            found.push(UserAssistValue {
                key_guid: guid.clone(),
                encoded_name,
                data: value.data,
            });
        } // End of for value.
    } // End of for guid.

    Ok(found)
} // End of fn read_user_assist.

/// Every MSI product of the current user's SID in all three contexts.
fn list_msi_products(cancel: &CancelToken) -> Result<Vec<MsiProduct>, OsError> {
    let sid: Vec<u16> = current_sid_wide()?;
    let codes: Vec<(Vec<u16>, MsiContext)> = enumerate_msi_codes(&sid, cancel)?;
    let mut products: Vec<MsiProduct> = Vec::with_capacity(codes.len());

    for (code, context) in codes {
        check_cancel(cancel, OsOperation::ListInstalledSoftware)?;
        let product: MsiProduct = describe_msi_product(&code, context, &sid)?;

        products.push(product);
    } // End of for code.

    Ok(products)
} // End of fn list_msi_products.

/// The current user's SID as a NUL-terminated UTF-16 string.
fn current_sid_wide() -> Result<Vec<u16>, OsError> {
    let sid: String = crate::token::current_user_sid_string().map_err(|error| {
        let mapped = OsError::new(
            OsOperation::ListInstalledSoftware,
            OsTarget::System,
            error.kind(),
        );

        match error.code() {
            Some(code) => mapped.with_code(code),
            None => mapped,
        }
    })?; // End of closure sid error.

    Ok(to_wide_nul(OsStr::new(&sid)))
} // End of fn current_sid_wide.

/// The product codes (NUL-terminated) and contexts, by a bounded index loop that stops on
/// `ERROR_NO_MORE_ITEMS` or cancellation.
fn enumerate_msi_codes(
    sid: &[u16],
    cancel: &CancelToken,
) -> Result<Vec<(Vec<u16>, MsiContext)>, OsError> {
    let all_contexts: u32 = MSIINSTALLCONTEXT_ALL.0.cast_unsigned();
    let mut codes: Vec<(Vec<u16>, MsiContext)> = Vec::new();

    for index in 0..MAX_MSI_PRODUCTS {
        check_cancel(cancel, OsOperation::ListInstalledSoftware)?;
        let mut code: [u16; PRODUCT_CODE_UNITS + 1] = [0; PRODUCT_CODE_UNITS + 1];
        let mut context = MSIINSTALLCONTEXT::default();
        // SAFETY: `sid` is NUL-terminated and outlives the call; `code` is the 39-unit buffer
        // the signature requires; `context` is writable; the SID output is not requested.
        let status: u32 = unsafe {
            MsiEnumProductsExW(
                PCWSTR::null(),
                PCWSTR(sid.as_ptr()),
                all_contexts,
                index,
                Some(&mut code),
                Some(&raw mut context),
                None,
                None,
            )
        };

        match status {
            ERROR_SUCCESS => {
                let mapped: MsiContext = msi_context(context)?;
                codes.push((code.to_vec(), mapped));
            }
            ERROR_NO_MORE_ITEMS => break,
            other => return Err(msi_error(other)),
        } // End of match status.
    } // End of for index.

    Ok(codes)
} // End of fn enumerate_msi_codes.

/// Maps the context a product was found in.
fn msi_context(context: MSIINSTALLCONTEXT) -> Result<MsiContext, OsError> {
    match context {
        MSIINSTALLCONTEXT_USERMANAGED => Ok(MsiContext::UserManaged),
        MSIINSTALLCONTEXT_USERUNMANAGED => Ok(MsiContext::UserUnmanaged),
        MSIINSTALLCONTEXT_MACHINE => Ok(MsiContext::Machine),
        _ => Err(OsError::new(
            OsOperation::ListInstalledSoftware,
            OsTarget::System,
            OsErrorKind::InvalidData,
        )
        .with_code(context.0)),
    } // End of match context.
} // End of fn msi_context.

/// Reads a product's name, version, location and state.
fn describe_msi_product(
    code: &[u16],
    context: MsiContext,
    sid: &[u16],
) -> Result<MsiProduct, OsError> {
    let product = MsiQuery { code, context, sid };
    let code_units: Vec<u16> = code.iter().copied().take_while(|unit| *unit != 0).collect();
    let product_code: String = String::from_utf16(&code_units).map_err(|_| {
        OsError::new(
            OsOperation::ListInstalledSoftware,
            OsTarget::System,
            OsErrorKind::InvalidData,
        )
    })?;
    let name: Option<WideText> = product.property(INSTALLPROPERTY_PRODUCTNAME)?;
    let version: Option<WideText> = product.property(INSTALLPROPERTY_VERSIONSTRING)?;
    let location: Option<WideText> = product.property(INSTALLPROPERTY_INSTALLLOCATION)?;
    let state: Option<WideText> = product.property(INSTALLPROPERTY_PRODUCTSTATE)?;
    let advertised: bool = state
        .and_then(|text| text.to_string_exact())
        .is_some_and(|text| text == MSI_STATE_ADVERTISED);
    let install_location: Option<PathBuf> = location
        .filter(|text| !text.is_empty())
        .map(|text| PathBuf::from(text.to_os_string()));

    Ok(MsiProduct {
        product_code,
        context,
        name: name.filter(|text| !text.is_empty()),
        version: version.filter(|text| !text.is_empty()),
        install_location,
        advertised,
    })
} // End of fn describe_msi_product.

/// One product's code, context and the SID its user contexts are read for.
struct MsiQuery<'a> {
    /// The NUL-terminated product code.
    code: &'a [u16],
    /// The context it was found in.
    context: MsiContext,
    /// The NUL-terminated user SID.
    sid: &'a [u16],
} // End of struct MsiQuery.

impl MsiQuery<'_> {
    /// One property; `None` when the product or property is unknown. The buffer grows once
    /// to the size the first call reports.
    fn property(&self, property: PCWSTR) -> Result<Option<WideText>, OsError> {
        let mut capacity: u32 = MSI_PROPERTY_UNITS;

        for _attempt in 0..2 {
            let mut buffer: Vec<u16> = vec![0; usize::try_from(capacity).unwrap_or(0)];
            let mut length: u32 = capacity;
            let status: u32 = self.read_into(property, &mut buffer, &mut length);

            match status {
                ERROR_SUCCESS => {
                    let used: usize = usize::try_from(length).unwrap_or(0).min(buffer.len());
                    let units: Vec<u16> = buffer.get(..used).unwrap_or(&[]).to_vec();
                    return Ok(Some(WideText::from_units(units)));
                }
                ERROR_MORE_DATA => {
                    capacity = grown_capacity(length)?;
                }
                ERROR_UNKNOWN_PROPERTY | ERROR_UNKNOWN_PRODUCT => return Ok(None),
                other => return Err(msi_error(other)),
            } // End of match status.
        } // End of for attempt.

        Err(OsError::new(
            OsOperation::ListInstalledSoftware,
            OsTarget::System,
            OsErrorKind::InvalidData,
        ))
    } // End of fn property.

    /// One `MsiGetProductInfoExW` call; the machine context takes no SID.
    fn read_into(&self, property: PCWSTR, buffer: &mut [u16], length: &mut u32) -> u32 {
        let user_sid: PCWSTR = match self.context {
            MsiContext::Machine => PCWSTR::null(),
            MsiContext::UserManaged | MsiContext::UserUnmanaged => PCWSTR(self.sid.as_ptr()),
        }; // End of match context.
        let context: MSIINSTALLCONTEXT = match self.context {
            MsiContext::UserManaged => MSIINSTALLCONTEXT_USERMANAGED,
            MsiContext::UserUnmanaged => MSIINSTALLCONTEXT_USERUNMANAGED,
            MsiContext::Machine => MSIINSTALLCONTEXT_MACHINE,
        }; // End of match context.
        // SAFETY: the code, SID and property strings are NUL-terminated and outlive the call;
        // `buffer` holds `*length` writable units and `length` is writable.
        unsafe {
            MsiGetProductInfoExW(
                PCWSTR(self.code.as_ptr()),
                user_sid,
                context,
                property,
                Some(PWSTR(buffer.as_mut_ptr())),
                Some(std::ptr::from_mut(length)),
            )
        }
    } // End of fn read_into.
} // End of impl MsiQuery.

/// The buffer size for a reported length (plus the NUL), capped.
fn grown_capacity(reported: u32) -> Result<u32, OsError> {
    let wanted: Option<u32> = reported.checked_add(1);

    wanted
        .filter(|units| *units <= MAX_MSI_PROPERTY_UNITS)
        .ok_or_else(|| {
            OsError::new(
                OsOperation::ListInstalledSoftware,
                OsTarget::System,
                OsErrorKind::InvalidData,
            )
        })
} // End of fn grown_capacity.

/// An [`OsError`] for an MSI status code.
fn msi_error(status: u32) -> OsError {
    from_win32(OsOperation::ListInstalledSoftware, OsTarget::System, status)
} // End of fn msi_error.

/// The current user's AppX and MSIX packages (`FindPackagesForUser("")`).
fn list_appx_packages(cancel: &CancelToken) -> Result<Vec<AppxPackage>, OsError> {
    let manager = PackageManager::new().map_err(|error| appx_error(&error))?;
    let current_user = HSTRING::new();
    let packages = manager
        .FindPackagesByUserSecurityId(&current_user)
        .map_err(|error| appx_error(&error))?;
    let mut found: Vec<AppxPackage> = Vec::new();

    for package in packages.into_iter().take(MAX_APPX_PACKAGES) {
        check_cancel(cancel, OsOperation::ListInstalledSoftware)?;
        let described: AppxPackage = appx_from_package(&package)?;

        found.push(described);
    } // End of for package.

    Ok(found)
} // End of fn list_appx_packages.

/// One package's identity, names, location and framework flag; a display name or publisher
/// the package cannot resolve is `None`.
fn appx_from_package(package: &Package) -> Result<AppxPackage, OsError> {
    let id = package.Id().map_err(|error| appx_error(&error))?;
    let full_name: HSTRING = id.FullName().map_err(|error| appx_error(&error))?;
    let family_name: HSTRING = id.FamilyName().map_err(|error| appx_error(&error))?;
    let is_framework: bool = package.IsFramework().map_err(|error| appx_error(&error))?;
    let display_name: Option<WideText> = package.DisplayName().ok().and_then(non_empty_text);
    let publisher: Option<WideText> = package.PublisherDisplayName().ok().and_then(non_empty_text);
    let install_location: Option<PathBuf> = package
        .InstalledPath()
        .ok()
        .and_then(non_empty_text)
        .map(|text| PathBuf::from(OsString::from_wide(text.units())));

    Ok(AppxPackage {
        full_name: WideText::from_units(full_name.to_vec()),
        family_name: WideText::from_units(family_name.to_vec()),
        display_name,
        publisher,
        install_location,
        is_framework,
    })
} // End of fn appx_from_package.

/// The text of a non-empty `HSTRING`.
fn non_empty_text(text: HSTRING) -> Option<WideText> {
    let is_empty = text.is_empty();

    if is_empty {
        None
    } else {
        Some(WideText::from_units(text.to_vec()))
    }
} // End of fn non_empty_text.

/// An [`OsError`] for a package-manager failure.
fn appx_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::ListInstalledSoftware, OsTarget::System, error)
} // End of fn appx_error.

/// What is started: the program and its verbatim argument tail.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Launch {
    /// The absolute program path.
    program: PathBuf,
    /// The arguments, without NUL.
    arguments: Vec<u16>,
} // End of struct Launch.

/// Checks the command and turns it into a program and arguments.
fn resolve_launch(command: &UninstallCommand) -> Result<Launch, OsError> {
    match command {
        UninstallCommand::Program { program, arguments } => {
            require_local_program(program)?;

            Ok(Launch {
                program: program.clone(),
                arguments: arguments.units().to_vec(),
            })
        }
        UninstallCommand::Msi { product_code } => msiexec_launch(product_code),
    } // End of match command.
} // End of fn resolve_launch.

/// `System32\msiexec.exe /x {CODE}` after the code's shape is checked.
fn msiexec_launch(product_code: &str) -> Result<Launch, OsError> {
    let is_valid = is_product_code(product_code);

    if !is_valid {
        return Err(OsError::new(
            OsOperation::StartUninstaller,
            OsTarget::System,
            OsErrorKind::InvalidData,
        ));
    } // End of if not is_valid.

    let program: PathBuf = system_directory()?.join("msiexec.exe");
    require_local_program(&program)?;
    let arguments: Vec<u16> = msiexec_arguments(product_code);

    Ok(Launch { program, arguments })
} // End of fn msiexec_launch.

/// The `msiexec` argument tail for removing `product_code`.
#[must_use]
pub fn msiexec_arguments(product_code: &str) -> Vec<u16> {
    let text: String = format!("/x {product_code}");

    text.encode_utf16().collect()
} // End of fn msiexec_arguments.

/// True for a braced GUID: `{` 8-4-4-4-12 hexadecimal digits `}`.
#[must_use]
pub fn is_product_code(text: &str) -> bool {
    let bytes: &[u8] = text.as_bytes();
    let has_length = bytes.len() == PRODUCT_CODE_UNITS;
    let has_braces = bytes.first() == Some(&b'{') && bytes.last() == Some(&b'}');

    has_length
        && has_braces
        && bytes
            .iter()
            .enumerate()
            .skip(1)
            .take(PRODUCT_CODE_UNITS - 2)
            .all(|(index, byte)| is_guid_character(index, *byte))
} // End of fn is_product_code.

/// A hyphen where a braced GUID has one, a hexadecimal digit elsewhere.
fn is_guid_character(index: usize, byte: u8) -> bool {
    let is_hyphen_position = GUID_HYPHENS.contains(&index);

    if is_hyphen_position {
        byte == b'-'
    } else {
        byte.is_ascii_hexdigit()
    }
} // End of fn is_guid_character.

/// True for an absolute path on a local drive letter (`C:\...` or `\\?\C:\...`); UNC,
/// device and relative paths are refused.
#[must_use]
pub fn is_local_absolute(path: &Path) -> bool {
    let first: Option<Component<'_>> = path.components().next();
    let is_drive = match first {
        Some(Component::Prefix(prefix)) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        _ => false,
    }; // End of match first.

    is_drive && path.is_absolute()
} // End of fn is_local_absolute.

/// True when the path's extension is `.exe` (any case). Only programs are started: any other
/// file would run through its association (`cmd`, `wscript`, `regedit`) with registry data.
#[must_use]
pub fn is_exe_program(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
} // End of fn is_exe_program.

/// Refuses a program that is not an existing `.exe` file at an absolute local path, checked
/// on the path as given and again on its final path (links and junctions resolved), so a
/// link cannot lead to a network share or to a non-program file.
fn require_local_program(program: &Path) -> Result<(), OsError> {
    require_local_exe_path(program)?;
    require_existing_file(program)?;

    let final_path: PathBuf = resolved_program(program)?;

    require_local_exe_path(&final_path)
} // End of fn require_local_program.

/// Refuses (`InvalidData`) a path that is not absolute on a local drive or is not a `.exe`.
fn require_local_exe_path(path: &Path) -> Result<(), OsError> {
    let is_local = is_local_absolute(path);
    let is_exe = is_exe_program(path);
    let is_allowed = is_local && is_exe;

    if is_allowed {
        Ok(())
    } else {
        Err(OsError::new(
            OsOperation::StartUninstaller,
            OsTarget::Path(path.to_path_buf()),
            OsErrorKind::InvalidData,
        ))
    } // End of if is_allowed.
} // End of fn require_local_exe_path.

/// The program's final path, following links and junctions, read by an attribute-only handle
/// (no content is opened).
fn resolved_program(program: &Path) -> Result<PathBuf, OsError> {
    let operation = OsOperation::StartUninstaller;
    let handle: OwnedHandle =
        open_handle(program, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS).map_err(
            |error| from_windows(operation, OsTarget::Path(program.to_path_buf()), &error),
        )?;

    final_path_of(&handle, program, operation)
} // End of fn resolved_program.

/// Refuses a program path that does not name an existing file.
fn require_existing_file(program: &Path) -> Result<(), OsError> {
    let target = OsTarget::Path(program.to_path_buf());

    match std::fs::metadata(program) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(OsError::new(
            OsOperation::StartUninstaller,
            target,
            OsErrorKind::NotFound,
        )),
        Err(error) => {
            Err(
                OsError::new(OsOperation::StartUninstaller, target, OsErrorKind::NotFound)
                    .with_source(error),
            )
        }
    } // End of match metadata.
} // End of fn require_existing_file.

/// The system directory (`%SystemRoot%\System32`), from the OS rather than the environment.
fn system_directory() -> Result<PathBuf, OsError> {
    let mut buffer: Vec<u16> = vec![0; 1024];
    // SAFETY: `buffer` is a writable slice that outlives the call; its length is passed.
    let length: u32 = unsafe { GetSystemDirectoryW(Some(&mut buffer)) };
    let used: usize = usize::try_from(length).unwrap_or(usize::MAX);
    let is_valid = used > 0 && used < buffer.len();

    if !is_valid {
        let error = windows::core::Error::from_thread();
        return Err(from_windows(
            OsOperation::StartUninstaller,
            OsTarget::System,
            &error,
        ));
    } // End of if not is_valid.

    let units: &[u16] = buffer.get(..used).unwrap_or(&[]);

    Ok(PathBuf::from(OsString::from_wide(units)))
} // End of fn system_directory.

/// Starts the program with the `open` verb (never `runas`) and returns its process handle.
fn shell_open(launch: &Launch) -> Result<OwnedHandle, OsError> {
    let target = OsTarget::Path(launch.program.clone());
    let _apartment = ComApartment::enter()
        .map_err(|error| from_windows(OsOperation::StartUninstaller, target.clone(), &error))?;
    let file: Vec<u16> = to_wide_nul(launch.program.as_os_str());
    let parameters: Vec<u16> = launch.arguments.iter().copied().chain([0]).collect();
    let has_arguments = !launch.arguments.is_empty();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("open"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: if has_arguments {
            PCWSTR(parameters.as_ptr())
        } else {
            PCWSTR::null()
        },
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: `info` is a fully initialized SHELLEXECUTEINFOW whose strings are NUL-terminated
    // and outlive the call; COM is initialized on this thread by `_apartment`.
    unsafe { ShellExecuteExW(&raw mut info) }
        .map_err(|error| from_windows(OsOperation::StartUninstaller, target.clone(), &error))?;
    // SAFETY: SEE_MASK_NOCLOSEPROCESS hands the new process handle to the caller, who owns it
    // and closes it; nothing else holds it.
    let process: Option<OwnedHandle> = unsafe { OwnedHandle::new(info.hProcess) };

    // No handle after a successful call: the program may have started, so this is not
    // `Unsupported` (which would say nothing ran); the outcome cannot be awaited.
    process.ok_or_else(|| OsError::new(OsOperation::StartUninstaller, target, OsErrorKind::Other))
} // End of fn shell_open.

/// Waits for the process to exit, checking `cancel` between short waits; cancelling stops the
/// wait and leaves the process running.
fn wait_for_exit(
    process: &OwnedHandle,
    cancel: &CancelToken,
    program: &Path,
) -> Result<u32, OsError> {
    let target = OsTarget::Path(program.to_path_buf());

    loop {
        // SAFETY: `process` is a live process handle owned by the caller.
        let waited = unsafe { WaitForSingleObject(process.raw(), WAIT_POLL_MILLISECONDS) };

        if waited == WAIT_OBJECT_0 {
            break;
        } else if waited == WAIT_TIMEOUT {
            let is_cancelled = cancel.is_cancelled();

            if is_cancelled {
                return Err(OsError::cancelled(OsOperation::StartUninstaller, target));
            } // End of if is_cancelled.
        } else {
            let error = windows::core::Error::from_thread();
            return Err(from_windows(OsOperation::StartUninstaller, target, &error));
        } // End of if waited.
    } // End of loop wait.

    let mut exit_code: u32 = 0;
    // SAFETY: `process` is a live process handle and `exit_code` is writable for the call.
    unsafe { GetExitCodeProcess(process.raw(), &raw mut exit_code) }
        .map_err(|error| from_windows(OsOperation::StartUninstaller, target, &error))?;

    Ok(exit_code)
} // End of fn wait_for_exit.

/// `Err(cancelled)` once `cancel` fired.
fn check_cancel(cancel: &CancelToken, operation: OsOperation) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_| OsError::cancelled(operation, OsTarget::System))
} // End of fn check_cancel.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_codes_need_braces_hyphens_and_hex() {
        assert!(is_product_code("{23170F69-40C1-2702-2409-000001000000}"));
        assert!(is_product_code("{a0b1c2d3-e4f5-a6b7-c8d9-e0f1a2b3c4d5}"));
        assert!(!is_product_code("23170F69-40C1-2702-2409-000001000000"));
        assert!(!is_product_code("{23170F69-40C1-2702-2409-00000100000}"));
        assert!(!is_product_code("{23170F69-40C1-2702-2409-0000010000000}"));
        assert!(!is_product_code("{23170F69_40C1-2702-2409-000001000000}"));
        assert!(!is_product_code("{23170G69-40C1-2702-2409-000001000000}"));
        assert!(!is_product_code(
            "{23170F69-40C1-2702-2409-000001000000} & calc"
        ));
        assert!(!is_product_code(""));
    }

    #[test]
    fn msiexec_arguments_remove_the_product() {
        let arguments = msiexec_arguments("{23170F69-40C1-2702-2409-000001000000}");
        assert_eq!(
            String::from_utf16(&arguments).unwrap(),
            "/x {23170F69-40C1-2702-2409-000001000000}"
        );
    }

    #[test]
    fn only_absolute_local_drive_paths_are_accepted() {
        assert!(is_local_absolute(Path::new(
            r"C:\Program Files\App\uninst.exe"
        )));
        assert!(is_local_absolute(Path::new(r"\\?\D:\App\uninst.exe")));
        assert!(!is_local_absolute(Path::new(r"uninst.exe")));
        assert!(!is_local_absolute(Path::new(r"C:uninst.exe")));
        assert!(!is_local_absolute(Path::new(r"\\host\C$\uninst.exe")));
        assert!(!is_local_absolute(Path::new(
            r"\\?\UNC\host\share\uninst.exe"
        )));
        assert!(!is_local_absolute(Path::new(r"\\.\PhysicalDrive0")));
    }

    #[test]
    fn a_relative_or_missing_program_is_refused_before_anything_starts() {
        let relative = UninstallCommand::Program {
            program: PathBuf::from("uninst.exe"),
            arguments: WideText::from_str_units("/S"),
        };
        let refused = resolve_launch(&relative).unwrap_err();
        assert_eq!(refused.kind(), OsErrorKind::InvalidData);

        let missing = UninstallCommand::Program {
            program: PathBuf::from(r"Z:\candor-does-not-exist\uninst.exe"),
            arguments: WideText::from_str_units(""),
        };
        assert_eq!(
            resolve_launch(&missing).unwrap_err().kind(),
            OsErrorKind::NotFound
        );

        let bad_code = UninstallCommand::Msi {
            product_code: "{not-a-guid}".to_owned(),
        };
        assert_eq!(
            resolve_launch(&bad_code).unwrap_err().kind(),
            OsErrorKind::InvalidData
        );
    }

    #[test]
    fn a_script_shortcut_or_other_non_exe_program_is_refused_before_anything_starts() {
        for name in [
            "uninst.cmd",
            "uninst.bat",
            "uninst.vbs",
            "uninst.reg",
            "uninst.lnk",
            "uninst.exe.cmd",
            "uninst",
        ] {
            let program: PathBuf = PathBuf::from(r"Z:\candor-does-not-exist").join(name);
            let command = UninstallCommand::Program {
                program,
                arguments: WideText::from_str_units(""),
            };

            assert_eq!(
                resolve_launch(&command).unwrap_err().kind(),
                OsErrorKind::InvalidData,
                "{name}"
            );
        } // End of for name.
    } // End of fn a_script_shortcut_or_other_non_exe_program_is_refused_before_anything_starts.

    #[test]
    fn an_exe_in_any_case_is_a_program() {
        assert!(is_exe_program(Path::new(r"C:\App\Uninst.EXE")));
        assert!(is_exe_program(Path::new(
            r"C:\Windows\System32\msiexec.exe"
        )));
        assert!(!is_exe_program(Path::new(r"C:\App\uninst.cmd")));
        assert!(!is_exe_program(Path::new(r"C:\App\uninst.lnk")));
        assert!(!is_exe_program(Path::new(r"C:\App\exe")));
    } // End of fn an_exe_in_any_case_is_a_program.

    #[test]
    fn program_arguments_pass_through_verbatim() {
        let program = system_directory().unwrap().join("msiexec.exe");
        let tail: Vec<u16> = vec![0x0022, 0xD800, 0x0020, 0x002F, 0x0053];
        let command = UninstallCommand::Program {
            program: program.clone(),
            arguments: WideText::from_units(tail.clone()),
        };
        let launch = resolve_launch(&command).unwrap();
        assert_eq!(launch.program, program);
        assert_eq!(launch.arguments, tail);
    }

    #[test]
    fn a_valid_product_code_resolves_to_system_msiexec() {
        let command = UninstallCommand::Msi {
            product_code: "{23170F69-40C1-2702-2409-000001000000}".to_owned(),
        };
        let launch = resolve_launch(&command).unwrap();
        assert!(launch.program.ends_with("msiexec.exe"));
        assert!(
            launch
                .program
                .to_string_lossy()
                .to_lowercase()
                .contains("system32")
        );
        assert_eq!(
            String::from_utf16(&launch.arguments).unwrap(),
            "/x {23170F69-40C1-2702-2409-000001000000}"
        );
    }

    #[test]
    fn child_paths_join_with_one_backslash() {
        let parent = WideText::from_str_units(r"SOFTWARE\X");
        let joined = child_path(&parent, &[0x41, 0xDC00]);
        assert_eq!(
            joined.units(),
            &[
                0x53, 0x4F, 0x46, 0x54, 0x57, 0x41, 0x52, 0x45, 0x5C, 0x58, 0x5C, 0x41, 0xDC00
            ]
        );
    }

    #[test]
    fn property_buffer_growth_is_capped() {
        assert_eq!(grown_capacity(300).unwrap(), 301);
        assert!(grown_capacity(40_000).is_err());
        assert!(grown_capacity(u32::MAX).is_err());
    }
} // End of mod tests.
