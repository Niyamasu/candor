//! Real-OS checks of the installed-software, drive-health and power readers (Phase 3, E and
//! F). They run only with `CANDOR_REAL_OS_TESTS=1` and are read-only: they list the
//! `Uninstall` keys, the MSI products, the AppX packages, the drives with their health
//! queries, and the power state. No uninstaller is ever started; the only uninstaller call
//! here is refused by validation before anything runs. ATA S.M.A.R.T. is asked only when the
//! test process is not elevated, so its read/write open is refused by Windows.
//!
//! Each test prints what it saw (`--nocapture`) so the probe results can be recorded.

#![forbid(unsafe_code)]
#![cfg(windows)]

use std::path::PathBuf;

use candor_os::{
    CancelToken, DriveHealthSource, InstalledSoftware, OsErrorKind, PowerSource, QueryAnswer,
    RegistryHive, RegistryView, UninstallCommand, WideText,
};
use candor_os_windows::drives::{NVME_HEALTH_LOG_BYTES, WindowsDriveHealth};
use candor_os_windows::power::{BATTERY_INFORMATION_BYTES, WindowsPowerSource};
use candor_os_windows::software::{WindowsInstalledSoftware, is_product_code};
use candor_os_windows::token::is_elevated;

#[cfg(test)]
fn real_os_enabled(name: &str) -> bool {
    let enabled = std::env::var("CANDOR_REAL_OS_TESTS").is_ok_and(|value| value == "1");
    if !enabled {
        eprintln!("skipped {name}: CANDOR_REAL_OS_TESTS is not 1");
    }
    enabled
} // End of fn real_os_enabled.

#[test]
fn uninstall_entries_list_every_hive_and_view() {
    if !real_os_enabled("uninstall_entries_list_every_hive_and_view") {
        return;
    }
    let software = WindowsInstalledSoftware::new();
    let sources = [
        (RegistryHive::LocalMachine, RegistryView::Native),
        (RegistryHive::LocalMachine, RegistryView::Wow6432),
        (RegistryHive::CurrentUser, RegistryView::Native),
    ];
    let mut total = 0_usize;
    for (hive, view) in sources {
        let entries = software.uninstall_entries(hive, view).unwrap();
        let with_size = entries
            .iter()
            .filter(|entry| entry.estimated_size.is_some())
            .count();
        let system = entries
            .iter()
            .filter(|entry| entry.system_component)
            .count();
        let msi = entries
            .iter()
            .filter(|entry| entry.windows_installer)
            .count();
        println!(
            "uninstall {hive:?}/{view:?}: {} entries, {with_size} with EstimatedSize, {system} system components, {msi} Windows Installer",
            entries.len()
        );
        for entry in &entries {
            assert!(!entry.key_name.is_empty());
            assert_eq!(entry.hive, Some(hive));
            assert_eq!(entry.view, Some(view));
        }
        for entry in entries
            .iter()
            .filter(|entry| entry.estimated_size.is_some())
            .take(5)
        {
            println!(
                "  sample: {} | EstimatedSize={:?} | InstallLocation={:?}",
                entry
                    .display_name
                    .as_ref()
                    .map(WideText::to_string_lossy)
                    .unwrap_or_default(),
                entry.estimated_size,
                entry.install_location
            );
        }
        total += entries.len();
    }
    assert!(total > 0, "a Windows install always lists some programs");
}

#[test]
fn msi_products_have_braced_product_codes() {
    if !real_os_enabled("msi_products_have_braced_product_codes") {
        return;
    }
    let products = WindowsInstalledSoftware::new()
        .msi_products(&CancelToken::new())
        .unwrap();
    let advertised = products.iter().filter(|product| product.advertised).count();
    println!("msi: {} products, {advertised} advertised", products.len());
    for product in &products {
        assert!(
            is_product_code(&product.product_code),
            "{}",
            product.product_code
        );
    }
}

#[test]
fn msi_enumeration_stops_on_cancel() {
    if !real_os_enabled("msi_enumeration_stops_on_cancel") {
        return;
    }
    let cancel = CancelToken::new();
    cancel.cancel();
    let refused = WindowsInstalledSoftware::new()
        .msi_products(&cancel)
        .unwrap_err();
    assert_eq!(refused.kind(), OsErrorKind::Cancelled);
}

#[test]
fn appx_packages_of_the_current_user_are_listed() {
    if !real_os_enabled("appx_packages_of_the_current_user_are_listed") {
        return;
    }
    let packages = WindowsInstalledSoftware::new()
        .appx_packages(&CancelToken::new())
        .unwrap();
    let frameworks = packages
        .iter()
        .filter(|package| package.is_framework)
        .count();
    println!("appx: {} packages, {frameworks} frameworks", packages.len());
    assert!(
        !packages.is_empty(),
        "Windows always has packages for the user"
    );
    for package in &packages {
        assert!(!package.full_name.is_empty());
        assert!(!package.family_name.is_empty());
    }
}

#[test]
fn user_assist_values_are_read_raw() {
    if !real_os_enabled("user_assist_values_are_read_raw") {
        return;
    }
    let values = WindowsInstalledSoftware::new().user_assist().unwrap();
    let guids: std::collections::BTreeSet<Vec<u16>> = values
        .iter()
        .map(|value| value.key_guid.units().to_vec())
        .collect();
    println!(
        "userassist: {} values under {} GUID keys",
        values.len(),
        guids.len()
    );
}

#[test]
fn an_invalid_uninstall_command_is_refused_before_anything_starts() {
    if !real_os_enabled("an_invalid_uninstall_command_is_refused_before_anything_starts") {
        return;
    }
    let software = WindowsInstalledSoftware::new();
    let cancel = CancelToken::new();
    let bad_code = UninstallCommand::Msi {
        product_code: "{0000-not-a-guid}".to_owned(),
    };
    let relative = UninstallCommand::Program {
        program: PathBuf::from("uninstall.exe"),
        arguments: WideText::from_str_units("/S"),
    };
    assert_eq!(
        software
            .run_uninstaller(&bad_code, &cancel)
            .unwrap_err()
            .kind(),
        OsErrorKind::InvalidData
    );
    assert_eq!(
        software
            .run_uninstaller(&relative, &cancel)
            .unwrap_err()
            .kind(),
        OsErrorKind::InvalidData
    );
}

#[test]
fn drives_and_their_health_queries_answer_or_say_not_supported() {
    if !real_os_enabled("drives_and_their_health_queries_answer_or_say_not_supported") {
        return;
    }
    let source = WindowsDriveHealth::new();
    let drives = source.drives(&CancelToken::new()).unwrap();
    assert!(!drives.is_empty(), "the system disk is always present");
    let elevated = is_elevated().unwrap();
    for drive in &drives {
        println!(
            "drive {}: model={:?} bus={:?} media={:?} trim={:?} size={:?} letters={:?}",
            drive.drive.0,
            drive.model,
            drive.bus,
            drive.media,
            drive.trim_supported,
            drive.size_bytes,
            drive.volume_letters
        );
        match source.nvme_health_log(drive.drive).unwrap() {
            QueryAnswer::Answered(log) => {
                assert_eq!(log.len(), NVME_HEALTH_LOG_BYTES);
                let kelvin = u16::from_le_bytes([log[1], log[2]]);
                println!(
                    "  nvme log: answered; critical warning {:#04x}, composite {} K, available spare {}%, percentage used {}%",
                    log[0], kelvin, log[3], log[5]
                );
            }
            QueryAnswer::NotSupported { os_code } => {
                println!("  nvme log: not supported (os code {os_code:?})");
            }
        }
        match source.temperatures(drive.drive).unwrap() {
            QueryAnswer::Answered(readings) => println!("  temperatures: {readings:?}"),
            QueryAnswer::NotSupported { os_code } => {
                println!("  temperatures: not supported (os code {os_code:?})");
            }
        }
        if elevated {
            println!("  ata smart: not asked (the test process is elevated)");
            continue;
        }
        match source.ata_smart(drive.drive) {
            Ok(QueryAnswer::Answered(data)) => {
                println!("  ata smart: answered, {} bytes", data.attributes.len());
            }
            Ok(QueryAnswer::NotSupported { os_code }) => {
                println!("  ata smart: not supported (os code {os_code:?})");
            }
            Err(error) => {
                assert_eq!(error.kind(), OsErrorKind::NeedsElevation);
                println!("  ata smart: needs elevation (code {:?})", error.code());
            }
        }
    }
}

#[test]
fn a_missing_drive_number_is_not_found() {
    if !real_os_enabled("a_missing_drive_number_is_not_found") {
        return;
    }
    let refused = WindowsDriveHealth::new()
        .temperatures(candor_os::PhysicalDrive(63))
        .unwrap_err();
    assert_eq!(refused.kind(), OsErrorKind::NotFound);
}

#[test]
fn power_state_reads_ac_and_batteries_without_admin() {
    if !real_os_enabled("power_state_reads_ac_and_batteries_without_admin") {
        return;
    }
    let state = WindowsPowerSource::new()
        .power_state(&CancelToken::new())
        .unwrap();
    println!(
        "power: ac {:?}, {} batteries (elevated: {})",
        state.ac_line,
        state.batteries.len(),
        is_elevated().unwrap()
    );
    for battery in &state.batteries {
        assert_eq!(battery.information.len(), BATTERY_INFORMATION_BYTES);
        let designed = u32::from_le_bytes(battery.information[12..16].try_into().unwrap());
        let full = u32::from_le_bytes(battery.information[16..20].try_into().unwrap());
        let cycles = u32::from_le_bytes(battery.information[32..36].try_into().unwrap());
        println!(
            "  battery {}: designed {designed}, full charge {full}, cycles {cycles}",
            battery.index
        );
    }
}
