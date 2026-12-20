//! Phase 3 parser tests over fixture files and property tests: the StartupApproved round trip
//! (PLAN.md D7) and "no parser panics on arbitrary bytes" for every Phase 3 format.

#![forbid(unsafe_code)]

use candor_fs_parsers::FormatError;
use candor_fs_parsers::ata_smart::parse_attributes;
use candor_fs_parsers::battery::parse_information;
use candor_fs_parsers::browser_ext::{ExtensionRecord, chromium_extensions, firefox_extensions};
use candor_fs_parsers::command_line::{self, ParsedCommand};
use candor_fs_parsers::nvme_health;
use candor_fs_parsers::startup_approved::{
    APPROVED_LEN, ApprovedState, decode, encode_disabled, encode_enabled,
};
use candor_fs_parsers::userassist::{parse_value, rot13};
use proptest::prelude::*;

/// The Chromium fixture: three extensions (state 1, disable_reasons [1], neither).
const CHROMIUM_FIXTURE: &[u8] = include_bytes!("fixtures/p3/chromium_secure_preferences.json");

/// The Firefox fixture: two add-ons plus one entry without an id.
const FIREFOX_FIXTURE: &[u8] = include_bytes!("fixtures/p3/firefox_extensions.json");

/// Id, name, enabled state and location of one record, for compact assertions.
type RecordSummary<'a> = (&'a str, Option<&'a str>, Option<bool>, Option<&'a str>);

#[test]
fn chromium_fixture_lists_every_extension_with_its_state() {
    let records: Vec<ExtensionRecord> = chromium_extensions(CHROMIUM_FIXTURE).unwrap();
    let summary: Vec<RecordSummary<'_>> = records
        .iter()
        .map(|record| {
            (
                record.id.as_str(),
                record.name.as_deref(),
                record.enabled,
                record.location.as_deref(),
            )
        })
        .collect();

    assert_eq!(
        summary,
        vec![
            (
                "aapocclcgogkmnckokdopfmhonfmgoek",
                Some("Slides"),
                Some(true),
                Some("1")
            ),
            (
                "ghbmnnjooekpmoecnnnilnnbdlolhkhi",
                Some("Google Docs Offline"),
                Some(false),
                Some("1")
            ),
            (
                "mhjfbmdgcfjbbpaeojofohoefgiehjai",
                Some("Chrome PDF Viewer"),
                None,
                Some("5")
            ),
        ]
    );
    assert_eq!(records[0].from_store, Some(true));
    assert_eq!(records[2].from_store, None);
    assert_eq!(records[1].version.as_deref(), Some("1.97.1"));
} // End of fn chromium_fixture_lists_every_extension_with_its_state.

#[test]
fn firefox_fixture_lists_addons_and_skips_entries_without_an_id() {
    let records: Vec<ExtensionRecord> = firefox_extensions(FIREFOX_FIXTURE).unwrap();

    assert_eq!(records.len(), 2);
    assert_eq!(records[0].id, "uBlock0@raymondhill.net");
    assert_eq!(records[0].name.as_deref(), Some("uBlock Origin"));
    assert_eq!(records[0].enabled, Some(true));
    assert_eq!(records[0].location.as_deref(), Some("app-profile"));
    assert!(records[0].path.is_some());
    assert_eq!(records[1].enabled, Some(false));
    assert_eq!(records[1].path, None);
} // End of fn firefox_fixture_lists_addons_and_skips_entries_without_an_id.

#[test]
fn a_truncated_fixture_is_malformed() {
    let cut: &[u8] = &CHROMIUM_FIXTURE[..CHROMIUM_FIXTURE.len() / 2];

    assert!(matches!(
        chromium_extensions(cut),
        Err(FormatError::Malformed { .. })
    ));
} // End of fn a_truncated_fixture_is_malformed.

proptest! {
    #[test]
    fn startup_approved_disabled_round_trips(disabled_at in any::<u64>()) {
        let encoded: [u8; APPROVED_LEN] = encode_disabled(disabled_at);

        prop_assert_eq!(decode(&encoded), ApprovedState::Disabled { disabled_at });
    }

    #[test]
    fn startup_approved_never_calls_a_wrong_length_known(bytes in prop::collection::vec(any::<u8>(), 0..32)) {
        let state: ApprovedState = decode(&bytes);
        let is_known = state != ApprovedState::Unknown;

        prop_assert!(!is_known || bytes.len() == APPROVED_LEN);
    }

    #[test]
    fn rot13_is_an_involution(units in prop::collection::vec(any::<u16>(), 0..64)) {
        prop_assert_eq!(rot13(&rot13(&units)), units);
    }

    #[test]
    fn binary_parsers_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        let _approved = decode(&bytes);
        let _nvme = nvme_health::parse(&bytes);
        let _smart = parse_attributes(&bytes, Some(&bytes));
        let _user_assist = parse_value(&bytes);
        let _battery = parse_information(&bytes);
        let _chromium = chromium_extensions(&bytes);
        let _firefox = firefox_extensions(&bytes);
    }

    #[test]
    fn command_line_never_panics_and_keeps_units(units in prop::collection::vec(prop_oneof![
        Just(0x20_u16), Just(0x22), Just(0x2F), Just(0x7B), Just(0x7D), Just(0x2D),
        Just(0x2E), Just(0x65), Just(0x78), Just(0x58), Just(0x49), Just(0xD800),
        0x30_u16..0x3A, any::<u16>(),
    ], 0..80)) {
        if let Ok(ParsedCommand::Program(split)) = command_line::parse(&units) {
            let program_found = units
                .windows(split.program.len().max(1))
                .any(|window| window == split.program.as_slice());

            prop_assert!(!split.program.is_empty());
            prop_assert!(program_found);
            prop_assert!(units.ends_with(&split.arguments));
        }
    }
}

#[test]
fn startup_approved_enabled_round_trips() {
    assert_eq!(
        decode(&encode_enabled()),
        ApprovedState::Enabled { flag: 2 }
    );
} // End of fn startup_approved_enabled_round_trips.
