//! Real-OS checks of the Phase 3 admin readers, run only with `CANDOR_REAL_OS_TESTS=1`.
//!
//! Everything here is read-only: the service list and one service's configuration are read,
//! one system file's signature is verified, and the boot-event query is expected to be refused
//! to a standard user. The one change attempt (`set_start_config`) runs only when the token is
//! not elevated, writes the configuration the service already has, and must be refused at
//! `OpenServiceW` with `NeedsElevation` before any change call; so no service is ever changed.

#![cfg(windows)]
#![forbid(unsafe_code)]

use std::path::Path;

use candor_os::{
    CancelToken, OsErrorKind, RevocationCheck, ServiceStore, SignatureStatus, SignatureVerifier,
    StartupStore, WideText,
};
use candor_os_windows::services_config::WindowsServiceStore;
use candor_os_windows::signature::WindowsSignatureVerifier;
use candor_os_windows::startup::WindowsStartupStore;
use candor_os_windows::token::is_elevated;

/// The opt-in variable for real-OS tests.
const REAL_OS_VAR: &str = "CANDOR_REAL_OS_TESTS";

/// A system file that is always present and signed (embedded or by catalog).
const SYSTEM_FILE: &str = r"C:\Windows\System32\notepad.exe";

/// A service whose DACL gives `SERVICE_CHANGE_CONFIG` to Administrators only.
const PROTECTED_SERVICE: &str = "EventLog";

/// True when the real-OS tests were asked for.
fn real_os_enabled() -> bool {
    std::env::var(REAL_OS_VAR).is_ok_and(|value| value == "1")
} // End of fn real_os_enabled.

#[test]
fn services_are_listed_read_only_and_marked_possibly_incomplete() {
    if !real_os_enabled() {
        return;
    }

    let listing = WindowsServiceStore::new()
        .services(&CancelToken::new())
        .unwrap();
    let has_unnamed = listing
        .services
        .iter()
        .any(|service| service.name.is_empty());

    assert!(!listing.services.is_empty());
    assert!(listing.possibly_incomplete);
    assert!(!has_unnamed);
} // End of fn services_are_listed_read_only_and_marked_possibly_incomplete.

#[test]
fn one_service_config_reads_back_as_listed() {
    if !real_os_enabled() {
        return;
    }

    let store = WindowsServiceStore::new();
    let listing = store.services(&CancelToken::new()).unwrap();
    let name = WideText::from_str_units(PROTECTED_SERVICE);
    let listed = listing
        .services
        .iter()
        .find(|service| service.name.eq_ignore_case(&name))
        .expect("the EventLog service is listed");
    let read = store.start_config(&listed.name).unwrap();

    assert_eq!(read, listed.start);
} // End of fn one_service_config_reads_back_as_listed.

#[test]
fn a_standard_user_change_is_refused_with_needs_elevation() {
    let is_standard_user = !is_elevated().unwrap();

    if !(real_os_enabled() && is_standard_user) {
        return;
    }

    let store = WindowsServiceStore::new();
    let name = WideText::from_str_units(PROTECTED_SERVICE);
    let current = store.start_config(&name).unwrap();
    let error = store.set_start_config(&name, current).unwrap_err();

    assert_eq!(error.kind(), OsErrorKind::NeedsElevation);
    assert_eq!(store.start_config(&name).unwrap(), current);
} // End of fn a_standard_user_change_is_refused_with_needs_elevation.

#[test]
fn a_system_file_signature_is_trusted_without_revocation() {
    if !real_os_enabled() {
        return;
    }

    let info = WindowsSignatureVerifier::new()
        .verify(Path::new(SYSTEM_FILE), &CancelToken::new())
        .unwrap();

    assert_eq!(info.status, SignatureStatus::Trusted);
    assert_eq!(info.revocation, RevocationCheck::NotChecked);
    assert!(
        info.signer
            .is_some_and(|signer| signer.contains("Microsoft"))
    );
} // End of fn a_system_file_signature_is_trusted_without_revocation.

#[test]
fn a_missing_file_is_an_error_not_unsigned() {
    if !real_os_enabled() {
        return;
    }

    let missing = Path::new(r"C:\Windows\System32\candor-no-such-file.exe");
    let result = WindowsSignatureVerifier::new().verify(missing, &CancelToken::new());

    assert!(result.is_err());
} // End of fn a_missing_file_is_an_error_not_unsigned.

#[test]
fn boot_events_need_elevation_for_a_standard_user() {
    let is_standard_user = !is_elevated().unwrap();

    if !(real_os_enabled() && is_standard_user) {
        return;
    }

    let error = WindowsStartupStore::new()
        .boot_events(16, &CancelToken::new())
        .unwrap_err();

    assert_eq!(error.kind(), OsErrorKind::NeedsElevation);
} // End of fn boot_events_need_elevation_for_a_standard_user.

#[test]
fn a_cancelled_listing_stops_with_cancelled() {
    if !real_os_enabled() {
        return;
    }

    let cancel = CancelToken::new();

    cancel.cancel();

    let error = WindowsServiceStore::new().services(&cancel).unwrap_err();

    assert!(error.is_cancelled());
} // End of fn a_cancelled_listing_stops_with_cancelled.
