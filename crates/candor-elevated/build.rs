//! Build script of `candor-elevated.exe`:
//!
//! - links the helper with `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) on MSVC,
//!   so even the DLLs the loader maps before `main` come only from System32 and never from the
//!   helper's own, possibly user-writable, folder (at run time the helper also calls
//!   `SetDefaultDllDirectories` for later loads);
//! - embeds, on Windows targets and into the `candor-elevated` binary only, the application
//!   manifest (`requireAdministrator`, PLAN.md "Distribution") and a VERSIONINFO resource with
//!   the seven required strings (CompanyName, FileDescription, FileVersion, InternalName,
//!   OriginalFilename, ProductName, ProductVersion). The resource script is generated in
//!   `OUT_DIR` so the version numbers come from the crate version.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The MSVC linker flag that restricts the dependent-DLL search to System32.
const DEPENDENT_LOAD_FLAG: &str = "/DEPENDENTLOADFLAG:0x800";
/// The manifest, relative to the crate folder.
const MANIFEST: &str = "resources/candor-elevated.manifest";
/// The binary that gets the resources (test executables keep the default).
const BINARY: &str = "candor-elevated";
/// The generated resource script's file name in `OUT_DIR`.
const RESOURCE_SCRIPT: &str = "candor-elevated.rc";
/// VERSIONINFO CompanyName (the publisher in `candor-gui/tauri.conf.json`).
const COMPANY_NAME: &str = "Candor";
/// VERSIONINFO ProductName.
const PRODUCT_NAME: &str = "Candor";
/// VERSIONINFO FileDescription.
const FILE_DESCRIPTION: &str = "Candor elevated helper";
/// VERSIONINFO OriginalFilename.
const ORIGINAL_FILENAME: &str = "candor-elevated.exe";
/// VERSIONINFO LegalCopyright (the copyright in `candor-gui/tauri.conf.json`, matching
/// `LICENSE-MIT` and `LICENSE-APACHE`).
const COPYRIGHT: &str = "Copyright (c) 2026 Matheus LLima. Licensed under MIT OR Apache-2.0.";

/// The crate version as the four numbers of a VERSIONINFO `FILEVERSION`.
struct VersionNumbers {
    /// `major,minor,patch,0`.
    numbers: String,
    /// `major.minor.patch` as Cargo states it.
    text: String,
} // End of struct VersionNumbers.

fn main() -> Result<(), String> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed={MANIFEST}");

    let target_env: String = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_os: String = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let is_msvc = target_env == "msvc";
    let is_windows_target = target_os == "windows";

    if is_msvc {
        println!("cargo::rustc-link-arg-bins={DEPENDENT_LOAD_FLAG}");
    } // End of if is_msvc.

    if is_windows_target {
        embed_resources()?;
    } // End of if is_windows_target.

    Ok(())
} // End of fn main.

/// Writes the resource script into `OUT_DIR` and compiles it into the helper binary.
fn embed_resources() -> Result<(), String> {
    let out_dir: PathBuf = env_path("OUT_DIR")?;
    let crate_dir: PathBuf = env_path("CARGO_MANIFEST_DIR")?;
    let manifest: PathBuf = crate_dir.join(MANIFEST);
    let version: VersionNumbers = version_numbers()?;
    let script_text: String = resource_script(&manifest, &version)?;
    let script: PathBuf = out_dir.join(RESOURCE_SCRIPT);

    std::fs::write(&script, script_text)
        .map_err(|failure| format!("could not write {}: {failure}", script.display()))?;
    embed_resource::compile_for(&script, [BINARY], embed_resource::NONE)
        .manifest_required()
        .map_err(|failure| format!("could not embed the helper's resources: {failure}"))
} // End of fn embed_resources.

/// The path in the environment variable `name`, which Cargo sets for build scripts.
fn env_path(name: &str) -> Result<PathBuf, String> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("cargo did not set {name}"))
} // End of fn env_path.

/// The crate version from Cargo's `CARGO_PKG_VERSION_*` variables.
fn version_numbers() -> Result<VersionNumbers, String> {
    let major: u16 = version_part("CARGO_PKG_VERSION_MAJOR")?;
    let minor: u16 = version_part("CARGO_PKG_VERSION_MINOR")?;
    let patch: u16 = version_part("CARGO_PKG_VERSION_PATCH")?;

    Ok(VersionNumbers {
        numbers: format!("{major},{minor},{patch},0"),
        text: format!("{major}.{minor}.{patch}"),
    })
} // End of fn version_numbers.

/// One version number; VERSIONINFO keeps each in 16 bits.
fn version_part(name: &str) -> Result<u16, String> {
    let text: String =
        std::env::var(name).map_err(|failure| format!("cargo did not set {name}: {failure}"))?;

    text.parse::<u16>()
        .map_err(|failure| format!("{name}={text} does not fit VERSIONINFO: {failure}"))
} // End of fn version_part.

/// The resource script: the manifest (id 1, `RT_MANIFEST` = 24) and the VERSIONINFO block.
fn resource_script(manifest: &Path, version: &VersionNumbers) -> Result<String, String> {
    let manifest_path: &str = manifest
        .to_str()
        .ok_or_else(|| format!("the manifest path {} is not Unicode", manifest.display()))?;
    let manifest_text: String = rc_string(manifest_path);
    let strings: [(&str, &str); 8] = [
        ("CompanyName", COMPANY_NAME),
        ("FileDescription", FILE_DESCRIPTION),
        ("FileVersion", &version.text),
        ("InternalName", BINARY),
        ("LegalCopyright", COPYRIGHT),
        ("OriginalFilename", ORIGINAL_FILENAME),
        ("ProductName", PRODUCT_NAME),
        ("ProductVersion", &version.text),
    ];
    let mut script = String::new();
    let numbers: &str = &version.numbers;

    writeln!(script, "// Generated by candor-elevated/build.rs.").map_err(text_error)?;
    writeln!(script, "#pragma code_page(65001)").map_err(text_error)?;
    writeln!(script, "1 24 \"{manifest_text}\"").map_err(text_error)?;
    writeln!(script, "1 VERSIONINFO").map_err(text_error)?;
    writeln!(script, "FILEVERSION {numbers}").map_err(text_error)?;
    writeln!(script, "PRODUCTVERSION {numbers}").map_err(text_error)?;
    // VOS_NT_WINDOWS32 and VFT_APP.
    writeln!(script, "FILEOS 0x40004\nFILETYPE 0x1\nFILESUBTYPE 0x0").map_err(text_error)?;
    writeln!(script, "BEGIN\n  BLOCK \"StringFileInfo\"\n  BEGIN").map_err(text_error)?;
    // U.S. English, Unicode code page.
    writeln!(script, "    BLOCK \"040904b0\"\n    BEGIN").map_err(text_error)?;

    for (key, value) in strings {
        let quoted: String = rc_string(value);

        writeln!(script, "      VALUE \"{key}\", \"{quoted}\"").map_err(text_error)?;
    } // End of for key.

    writeln!(script, "    END\n  END").map_err(text_error)?;
    writeln!(script, "  BLOCK \"VarFileInfo\"\n  BEGIN").map_err(text_error)?;
    writeln!(script, "    VALUE \"Translation\", 0x409, 1200\n  END\nEND").map_err(text_error)?;
    Ok(script)
} // End of fn resource_script.

/// `text` as the inside of a resource-script string: backslashes and quotes doubled.
fn rc_string(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\"\"")
} // End of fn rc_string.

/// A formatting failure while building the script (writing to a `String` does not fail).
fn text_error(failure: std::fmt::Error) -> String {
    format!("could not format the resource script: {failure}")
} // End of fn text_error.
