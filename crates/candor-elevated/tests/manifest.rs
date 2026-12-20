//! `candor-elevated.exe` carries the plan's resources (PLAN.md "Distribution"): a manifest at
//! `requireAdministrator`, so the UAC prompt appears only when Candor starts the helper, and a
//! VERSIONINFO resource with the seven required strings. The checks read the manifest source
//! and the built image's bytes; nothing is started, so no prompt can appear.

#![forbid(unsafe_code)]

use std::path::Path;

/// The execution level of the helper.
const REQUIRE_ADMINISTRATOR: &str = r#"requestedExecutionLevel level="requireAdministrator""#;
/// Levels the helper must not ask for instead.
const OTHER_LEVELS: [&str; 2] = ["asInvoker", "highestAvailable"];
/// The VERSIONINFO string keys the plan requires on every executable.
const VERSION_KEYS: [&str; 7] = [
    "CompanyName",
    "FileDescription",
    "FileVersion",
    "InternalName",
    "OriginalFilename",
    "ProductName",
    "ProductVersion",
];

/// True when `haystack` contains `needle` as bytes.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
} // End of fn contains.

/// `text` as UTF-16LE bytes, the form VERSIONINFO strings take inside the image.
fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
} // End of fn utf16_bytes.

#[test]
fn manifest_source_asks_for_require_administrator_only() {
    let source = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("candor-elevated.manifest"),
    )
    .unwrap();

    assert!(contains(&source, REQUIRE_ADMINISTRATOR.as_bytes()));
    for level in OTHER_LEVELS {
        assert!(!contains(&source, level.as_bytes()), "{level}");
    }
} // End of fn manifest_source_asks_for_require_administrator_only.

#[cfg(windows)]
#[test]
fn built_exe_embeds_the_require_administrator_manifest() {
    // The RT_MANIFEST resource is stored as the manifest's UTF-8 bytes inside the image.
    let exe = std::fs::read(env!("CARGO_BIN_EXE_candor-elevated")).unwrap();

    assert!(
        contains(&exe, REQUIRE_ADMINISTRATOR.as_bytes()),
        "no requireAdministrator manifest in candor-elevated.exe"
    );
    assert!(
        !contains(&exe, br#"level="asInvoker""#),
        "candor-elevated.exe asks for asInvoker"
    );
} // End of fn built_exe_embeds_the_require_administrator_manifest.

#[cfg(windows)]
#[test]
fn built_exe_carries_every_versioninfo_string() {
    let exe = std::fs::read(env!("CARGO_BIN_EXE_candor-elevated")).unwrap();
    let version = utf16_bytes(env!("CARGO_PKG_VERSION"));

    for key in VERSION_KEYS {
        assert!(contains(&exe, &utf16_bytes(key)), "no {key} in VERSIONINFO");
    }
    assert!(contains(&exe, &utf16_bytes("candor-elevated.exe")));
    assert!(contains(&exe, &version), "no version string");
} // End of fn built_exe_carries_every_versioninfo_string.
