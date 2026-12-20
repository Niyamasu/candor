//! The `candor` executable must never raise a UAC prompt: its embedded manifest asks for
//! `asInvoker`, and nothing asks for more.

#![forbid(unsafe_code)]

use std::path::Path;

/// The execution level every default command runs at.
const AS_INVOKER: &str = r#"requestedExecutionLevel level="asInvoker""#;
/// Levels that would raise a UAC prompt.
const ELEVATED_LEVELS: [&str; 2] = ["requireAdministrator", "highestAvailable"];

/// True when `haystack` contains `needle` as bytes.
fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
} // End of fn contains.

#[test]
fn manifest_source_asks_for_as_invoker_only() {
    let source = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("candor.manifest"),
    )
    .unwrap();

    assert!(contains(&source, AS_INVOKER));
    for level in ELEVATED_LEVELS {
        assert!(!contains(&source, level), "{level}");
    }
} // End of fn manifest_source_asks_for_as_invoker_only.

#[cfg(windows)]
#[test]
fn built_exe_embeds_the_as_invoker_manifest() {
    // The RT_MANIFEST resource is stored as the manifest's UTF-8 bytes inside the image.
    let exe = std::fs::read(env!("CARGO_BIN_EXE_candor")).unwrap();

    assert!(
        contains(&exe, AS_INVOKER),
        "no asInvoker manifest in candor.exe"
    );
    for level in ELEVATED_LEVELS {
        assert!(!contains(&exe, level), "{level}");
    }
} // End of fn built_exe_embeds_the_as_invoker_manifest.

/// True when `haystack` contains `needle` encoded as UTF-16LE (how VERSIONINFO stores text).
#[cfg(windows)]
fn contains_utf16(haystack: &[u8], needle: &str) -> bool {
    let encoded: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();

    haystack
        .windows(encoded.len())
        .any(|window| window == encoded.as_slice())
} // End of fn contains_utf16.

#[cfg(windows)]
#[test]
fn built_exe_carries_every_required_versioninfo_string() {
    let exe = std::fs::read(env!("CARGO_BIN_EXE_candor")).unwrap();
    let version = env!("CARGO_PKG_VERSION");
    let required: [(&str, &str); 7] = [
        ("CompanyName", "Candor"),
        ("FileDescription", "Candor command line"),
        ("FileVersion", version),
        ("InternalName", "candor"),
        ("OriginalFilename", "candor.exe"),
        ("ProductName", "Candor"),
        ("ProductVersion", version),
    ];

    for (key, value) in required {
        assert!(contains_utf16(&exe, key), "no {key} in candor.exe");
        assert!(
            contains_utf16(&exe, value),
            "no {key} value {value} in candor.exe"
        );
    }
} // End of fn built_exe_carries_every_required_versioninfo_string.

#[test]
fn the_resource_template_names_all_seven_versioninfo_strings() {
    let template = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join("candor.rc"),
    )
    .unwrap();

    for key in [
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ] {
        assert!(template.contains(&format!("VALUE \"{key}\"")), "{key}");
    }
} // End of fn the_resource_template_names_all_seven_versioninfo_strings.
