//! Turning raw `Uninstall` entries, MSI products and AppX packages into [`InstalledProgram`]
//! records: the MSI cross-check by product code, hidden entries counted, install dates parsed
//! and uninstall commands split without a shell.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use candor_fs_parsers::command_line::{self, ParsedCommand, SplitCommand};
use candor_os::{
    AppxPackage, KnownFolders, MsiProduct, RegistryHive, RegistryView, UninstallCommand,
    UninstallEntry, WideText,
};

use super::model::{
    HiddenCounts, InstallDateMeaning, InstallDateValue, InstalledProgram, LastUse, MeasuredSize,
    ProgramId, ProgramSource, ReportedSize, ReportedUnit, UninstallBlock, UninstallRoute,
    UnmeasuredReason, WidePath,
};
use super::text::{expand_env, file_name_units, fold_path, id_text, path_from_units};

/// Bytes per `EstimatedSize` unit under the kibibyte convention.
const ESTIMATED_SIZE_UNIT_BYTES: u64 = 1024;

/// Programs that run other code (scripts, DLL entry points, shells): never started.
const HOST_PROGRAMS: [&str; 8] = [
    "rundll32.exe",
    "wscript.exe",
    "cscript.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "mshta.exe",
    "msiexec.exe",
];

/// The length of a `{GUID}` product code.
const PRODUCT_CODE_LEN: usize = 38;

/// Parses an `InstallDate` value written as `YYYYMMDD` (surrounding spaces ignored) into
/// (year, month, day); `None` for any other text or an impossible date.
#[must_use]
pub fn parse_install_date(units: &[u16]) -> Option<(u16, u8, u8)> {
    let text: String = String::from_utf16(units).ok()?;
    let trimmed: &str = text.trim();
    let is_eight_digits = trimmed.len() == 8 && trimmed.bytes().all(|byte| byte.is_ascii_digit());

    if !is_eight_digits {
        return None;
    } // End of if not is_eight_digits.

    let year: u16 = trimmed.get(0..4)?.parse().ok()?;
    let month: u8 = trimmed.get(4..6)?.parse().ok()?;
    let day: u8 = trimmed.get(6..8)?.parse().ok()?;
    let last_day: u8 = days_in_month(year, month)?;
    let is_valid_day = (1..=last_day).contains(&day);
    let is_valid_year = year >= 1980;

    (is_valid_day && is_valid_year).then_some((year, month, day))
} // End of fn parse_install_date.

/// The number of days in `month` of `year`; `None` for a month outside 1 to 12.
fn days_in_month(year: u16, month: u8) -> Option<u8> {
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);

    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if is_leap => Some(29),
        2 => Some(28),
        _ => None,
    } // End of match month.
} // End of fn days_in_month.

/// The install date value of `raw`, labelled with `meaning`.
pub(crate) fn install_date_value(
    raw: Option<&WideText>,
    meaning: InstallDateMeaning,
) -> InstallDateValue {
    match raw {
        None => InstallDateValue::NotRecorded,
        Some(text) => match parse_install_date(text.units()) {
            Some((year, month, day)) => InstallDateValue::Date {
                year,
                month,
                day,
                meaning,
            },
            None => InstallDateValue::Unparsed {
                raw: text.to_string_lossy(),
            },
        }, // End of match parse_install_date.
    } // End of match raw.
} // End of fn install_date_value.

/// The reported size of an `EstimatedSize` value.
pub(crate) fn reported_size(raw: Option<u32>) -> ReportedSize {
    match raw {
        None => ReportedSize::NotReported,
        Some(value) => {
            let bytes: u64 = u64::from(value).saturating_mul(ESTIMATED_SIZE_UNIT_BYTES);

            ReportedSize::Reported {
                raw: value,
                bytes,
                unit: ReportedUnit::KibibytesUnverified,
            }
        }
    } // End of match raw.
} // End of fn reported_size.

/// The product code `{GUID}` in upper case when `text` is one.
pub(crate) fn product_code_of(text: &WideText) -> Option<String> {
    let exact: String = text.to_string_exact()?;
    let is_guid_shape = exact.len() == PRODUCT_CODE_LEN
        && exact.starts_with('{')
        && exact.ends_with('}')
        && exact
            .chars()
            .all(|character| character.is_ascii_hexdigit() || "{}-".contains(character));

    is_guid_shape.then(|| exact.to_ascii_uppercase())
} // End of fn product_code_of.

/// Merges every source into visible programs and hidden counts.
pub(crate) struct Merger<'a> {
    /// MSI products by upper-case product code.
    msi: BTreeMap<String, &'a MsiProduct>,
    /// Environment lookup for `%VAR%` in uninstall strings.
    env: &'a dyn KnownFolders,
    /// Product codes already listed through an `Uninstall` subkey.
    listed_codes: BTreeSet<String>,
    /// The visible programs.
    pub(crate) programs: Vec<InstalledProgram>,
    /// The hidden counts.
    pub(crate) hidden: HiddenCounts,
} // End of struct Merger.

impl<'a> Merger<'a> {
    /// A merger cross-checking against `msi`.
    pub(crate) fn new(msi: &'a [MsiProduct], env: &'a dyn KnownFolders) -> Self {
        let by_code: BTreeMap<String, &'a MsiProduct> = msi
            .iter()
            .map(|product| (product.product_code.to_ascii_uppercase(), product))
            .collect();

        Self {
            msi: by_code,
            env,
            listed_codes: BTreeSet::new(),
            programs: Vec::new(),
            hidden: HiddenCounts::default(),
        }
    } // End of fn new.

    /// Adds the entries of one hive and view.
    pub(crate) fn add_entries(
        &mut self,
        hive: RegistryHive,
        view: RegistryView,
        entries: &[UninstallEntry],
    ) {
        for entry in entries {
            if let Some(program) = self.registry_program(hive, view, entry) {
                self.programs.push(program);
            } // End of if let program.
        } // End of for entry.
    } // End of fn add_entries.

    /// The program of one entry, or `None` (counted) when it is hidden.
    fn registry_program(
        &mut self,
        hive: RegistryHive,
        view: RegistryView,
        entry: &UninstallEntry,
    ) -> Option<InstalledProgram> {
        'done: {
            let Some(name) = self.visible_name(entry) else {
                break 'done None;
            }; // End of let-else name.

            let code: Option<String> = self.cross_checked_code(entry);
            let is_msi = code.is_some();
            let meaning: InstallDateMeaning = date_meaning(is_msi);
            let uninstall: UninstallRoute = self.entry_route(entry, code.as_deref());
            let id = ProgramId(format!(
                "uninstall/{}/{}/{}",
                hive_text(hive),
                view_text(view),
                id_text(&entry.key_name)
            ));

            Some(InstalledProgram {
                id,
                name,
                publisher: entry.publisher.clone(),
                version: entry.display_version.clone(),
                source: ProgramSource::Registry {
                    hive,
                    view,
                    key_name: entry.key_name.clone(),
                },
                product_code: code,
                install_location: entry.install_location.clone().map(WidePath),
                install_date: install_date_value(entry.install_date.as_ref(), meaning),
                reported_size: reported_size(entry.estimated_size),
                measured_size: unmeasured(),
                last_use: LastUse::Unknown,
                uninstall,
            })
        } // End of block 'done.
    } // End of fn registry_program.

    /// The display name of a visible entry; hidden entries are counted and give `None`.
    fn visible_name(&mut self, entry: &UninstallEntry) -> Option<WideText> {
        let has_parent = entry.parent_key_name.is_some();
        let name: Option<&WideText> = entry.display_name.as_ref().filter(|name| !name.is_empty());

        if entry.system_component {
            self.hidden.system_components += 1;
            None
        } else if has_parent {
            self.hidden.child_entries += 1;
            None
        } else if name.is_none() {
            self.hidden.unnamed += 1;
            None
        } else {
            name.cloned()
        } // End of if system_component.
    } // End of fn visible_name.

    /// The MSI product code of an entry whose key name is a product MSI lists (or that is
    /// marked `WindowsInstaller`), recorded as cross-checked.
    fn cross_checked_code(&mut self, entry: &UninstallEntry) -> Option<String> {
        let code: String = product_code_of(&entry.key_name)?;
        let is_listed_by_msi = self.msi.contains_key(&code);
        let is_msi = is_listed_by_msi || entry.windows_installer;

        if is_listed_by_msi {
            let is_new = self.listed_codes.insert(code.clone());

            if is_new {
                self.hidden.msi_cross_checked += 1;
            } // End of if is_new.
        } // End of if is_listed_by_msi.

        is_msi.then_some(code)
    } // End of fn cross_checked_code.

    /// How an entry is uninstalled: `msiexec /x` for MSI products, else its own string.
    fn entry_route(&self, entry: &UninstallEntry, code: Option<&str>) -> UninstallRoute {
        match (code, entry.uninstall_string.as_ref()) {
            (Some(product_code), _) => UninstallRoute::Command {
                command: UninstallCommand::Msi {
                    product_code: product_code.to_owned(),
                },
            },
            (None, Some(text)) => route_of_string(text, self.env),
            (None, None) => UninstallRoute::Unavailable {
                reason: UninstallBlock::NoCommand,
            },
        } // End of match code and uninstall_string.
    } // End of fn entry_route.

    /// Adds every MSI product not already listed through an `Uninstall` subkey.
    pub(crate) fn add_msi_only(&mut self, products: &[MsiProduct]) {
        for product in products {
            let code: String = product.product_code.to_ascii_uppercase();
            let is_listed = self.listed_codes.contains(&code);

            if is_listed {
                continue;
            } // End of if is_listed.

            self.listed_codes.insert(code.clone());
            self.programs.push(msi_program(product, code));
        } // End of for product.
    } // End of fn add_msi_only.

    /// Adds the AppX packages; frameworks are counted, not listed.
    pub(crate) fn add_appx(&mut self, packages: &[AppxPackage]) {
        for package in packages {
            if package.is_framework {
                self.hidden.frameworks += 1;
                continue;
            } // End of if is_framework.

            self.programs.push(appx_program(package));
        } // End of for package.
    } // End of fn add_appx.
} // End of impl Merger.

/// What an install date means for an MSI or other product.
fn date_meaning(is_msi: bool) -> InstallDateMeaning {
    if is_msi {
        InstallDateMeaning::LastServicing
    } else {
        InstallDateMeaning::Installed
    } // End of if is_msi.
} // End of fn date_meaning.

/// The placeholder measurement before the scanner runs.
fn unmeasured() -> MeasuredSize {
    MeasuredSize::Unknown {
        reason: UnmeasuredReason::NoLocation,
    }
} // End of fn unmeasured.

/// The record of an MSI product with no `Uninstall` subkey.
fn msi_program(product: &MsiProduct, code: String) -> InstalledProgram {
    let name: WideText = product
        .name
        .clone()
        .unwrap_or_else(|| WideText::from_str_units(&code));

    InstalledProgram {
        id: ProgramId(format!("msi/{code}")),
        name,
        publisher: None,
        version: product.version.clone(),
        source: ProgramSource::Msi {
            context: product.context,
        },
        product_code: Some(code.clone()),
        install_location: product.install_location.clone().map(WidePath),
        install_date: InstallDateValue::NotRecorded,
        reported_size: ReportedSize::NotReported,
        measured_size: unmeasured(),
        last_use: LastUse::Unknown,
        uninstall: UninstallRoute::Command {
            command: UninstallCommand::Msi { product_code: code },
        },
    }
} // End of fn msi_program.

/// The record of an AppX package.
fn appx_program(package: &AppxPackage) -> InstalledProgram {
    let name: WideText = package
        .display_name
        .clone()
        .unwrap_or_else(|| package.family_name.clone());

    InstalledProgram {
        id: ProgramId(format!("appx/{}", id_text(&package.family_name))),
        name,
        publisher: package.publisher.clone(),
        version: None,
        source: ProgramSource::Appx {
            family_name: package.family_name.clone(),
            full_name: package.full_name.clone(),
        },
        product_code: None,
        install_location: package.install_location.clone().map(WidePath),
        install_date: InstallDateValue::NotRecorded,
        reported_size: ReportedSize::NotReported,
        measured_size: unmeasured(),
        last_use: LastUse::Unknown,
        uninstall: UninstallRoute::OpenSettingsApps,
    }
} // End of fn appx_program.

/// The route of an `UninstallString`, split without a shell.
pub(crate) fn route_of_string(text: &WideText, env: &dyn KnownFolders) -> UninstallRoute {
    match command_line::parse(text.units()) {
        Err(_) => blocked(UninstallBlock::Unparsed),
        Ok(ParsedCommand::Msi { product_code }) => UninstallRoute::Command {
            command: UninstallCommand::Msi { product_code },
        },
        Ok(ParsedCommand::Program(split)) => program_route(&split, env),
    } // End of match parse.
} // End of fn route_of_string.

/// The route of a split program command.
fn program_route(split: &SplitCommand, env: &dyn KnownFolders) -> UninstallRoute {
    'done: {
        let Some(expanded) = expand_env(&split.program, env) else {
            break 'done blocked(UninstallBlock::NotAbsolute);
        }; // End of let-else expanded.

        let is_host = is_host_program(&expanded);

        if is_host {
            break 'done blocked(UninstallBlock::ScriptHost);
        } // End of if is_host.

        let program: PathBuf = path_from_units(&expanded);
        let is_absolute = is_absolute_windows_path(&expanded);

        if !is_absolute {
            break 'done blocked(UninstallBlock::NotAbsolute);
        } // End of if not is_absolute.

        UninstallRoute::Command {
            command: UninstallCommand::Program {
                program,
                arguments: WideText::from_units(split.arguments.clone()),
            },
        }
    } // End of block 'done.
} // End of fn program_route.

/// A blocked route.
fn blocked(reason: UninstallBlock) -> UninstallRoute {
    UninstallRoute::Unavailable { reason }
} // End of fn blocked.

/// True when the program's file name is a script host, shell or `msiexec` without a product
/// code.
fn is_host_program(program: &[u16]) -> bool {
    let name: Vec<u16> = fold_path(file_name_units(program));

    HOST_PROGRAMS.iter().any(|host| {
        let host_units: Vec<u16> = host.encode_utf16().collect();

        name == host_units
    })
} // End of fn is_host_program.

/// True for `X:\...` and `\\server\share\...` (Windows rules, whatever the build platform).
fn is_absolute_windows_path(units: &[u16]) -> bool {
    let folded: Vec<u16> = fold_path(units);
    let drive_letter: Option<&u16> = folded.first();
    let has_drive = drive_letter.is_some_and(|unit| (0x61..=0x7A).contains(unit))
        && folded.get(1) == Some(&0x3A)
        && folded.get(2) == Some(&0x5C);
    let has_unc = folded.get(0..2) == Some(&[0x5C, 0x5C]);

    has_drive || has_unc
} // End of fn is_absolute_windows_path.

/// The id text of a hive.
fn hive_text(hive: RegistryHive) -> &'static str {
    match hive {
        RegistryHive::CurrentUser => "hkcu",
        RegistryHive::LocalMachine => "hklm",
    } // End of match hive.
} // End of fn hive_text.

/// The id text of a view.
fn view_text(view: RegistryView) -> &'static str {
    match view {
        RegistryView::Native => "native",
        RegistryView::Wow6432 => "wow6432",
    } // End of match view.
} // End of fn view_text.

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    } // End of fn units.

    #[test]
    fn install_date_accepts_only_real_yyyymmdd_dates() {
        assert_eq!(parse_install_date(&units("20240229")), Some((2024, 2, 29)));
        assert_eq!(
            parse_install_date(&units(" 20231231 ")),
            Some((2023, 12, 31))
        );
        assert_eq!(parse_install_date(&units("20230229")), None);
        assert_eq!(parse_install_date(&units("20231301")), None);
        assert_eq!(parse_install_date(&units("2023-01-01")), None);
        assert_eq!(parse_install_date(&units("")), None);
        assert_eq!(parse_install_date(&[0xD800, 0x32]), None);
    } // End of fn install_date_accepts_only_real_yyyymmdd_dates.

    #[test]
    fn msi_dates_mean_last_servicing() {
        let raw = WideText::from_str_units("20240105");
        let value: InstallDateValue = install_date_value(Some(&raw), date_meaning(true));

        assert!(matches!(
            value,
            InstallDateValue::Date {
                meaning: InstallDateMeaning::LastServicing,
                ..
            }
        ));
    } // End of fn msi_dates_mean_last_servicing.

    #[test]
    fn product_codes_are_upper_case_guids_only() {
        let code = WideText::from_str_units("{90160000-008c-0000-0000-0000000ff1ce}");

        assert_eq!(
            product_code_of(&code).as_deref(),
            Some("{90160000-008C-0000-0000-0000000FF1CE}")
        );
        assert_eq!(
            product_code_of(&WideText::from_str_units("Notepad++")),
            None
        );
    } // End of fn product_codes_are_upper_case_guids_only.

    #[test]
    fn reported_size_is_kibibytes_unverified() {
        assert_eq!(
            reported_size(Some(2)),
            ReportedSize::Reported {
                raw: 2,
                bytes: 2048,
                unit: ReportedUnit::KibibytesUnverified
            }
        );
        assert_eq!(reported_size(None), ReportedSize::NotReported);
    } // End of fn reported_size_is_kibibytes_unverified.

    #[test]
    fn hosts_and_relative_paths_are_not_absolute_programs() {
        assert!(is_host_program(&units(r"C:\Windows\System32\RUNDLL32.EXE")));
        assert!(!is_host_program(&units(r"C:\App\unins000.exe")));
        assert!(is_absolute_windows_path(&units(r"C:\App\unins000.exe")));
        assert!(is_absolute_windows_path(&units(r"\\host\share\u.exe")));
        assert!(!is_absolute_windows_path(&units(r"unins000.exe")));
    } // End of fn hosts_and_relative_paths_are_not_absolute_programs.
} // End of mod tests.
