//! Embeds the resources of `candor.exe`: the application manifest (`requestedExecutionLevel`
//! `asInvoker`) and the VERSIONINFO block with the seven strings the plan requires
//! (CompanyName, FileDescription, FileVersion, InternalName, OriginalFilename, ProductName,
//! ProductVersion).
//!
//! `resources/candor.rc` is a template: this script fills in the version from Cargo and the
//! absolute manifest path, writes the result to `OUT_DIR` and compiles that copy.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

/// The resource script template.
const RESOURCE_TEMPLATE: &str = "resources/candor.rc";
/// The manifest itself.
const MANIFEST: &str = "resources/candor.manifest";

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed={RESOURCE_TEMPLATE}");
    println!("cargo:rerun-if-changed={MANIFEST}");

    let target_os: String = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let is_windows_target = target_os == "windows";

    if is_windows_target {
        let script: PathBuf = write_resource_script()?;

        // Only the `candor` binary gets the resources; test executables keep the default.
        embed_resource::compile_for(&script, ["candor"], embed_resource::NONE)
            .manifest_required()
            .map_err(|failure| format!("could not embed the application resources: {failure}"))?;
    } // End of if is_windows_target.

    Ok(())
} // End of fn main.

/// Fills the template and writes it to `OUT_DIR/candor.rc`; returns that path.
fn write_resource_script() -> Result<PathBuf, String> {
    let manifest_dir: PathBuf = PathBuf::from(required_env("CARGO_MANIFEST_DIR")?);
    let out_dir: PathBuf = PathBuf::from(required_env("OUT_DIR")?);
    let template_path: PathBuf = manifest_dir.join(RESOURCE_TEMPLATE);
    let template: String = std::fs::read_to_string(&template_path)
        .map_err(|failure| format!("could not read {}: {failure}", template_path.display()))?;
    let manifest_path: PathBuf = manifest_dir.join(MANIFEST);
    let script: String = fill_template(&template, &manifest_path)?;
    let script_path: PathBuf = out_dir.join("candor.rc");

    std::fs::write(&script_path, script)
        .map_err(|failure| format!("could not write {}: {failure}", script_path.display()))?;
    Ok(script_path)
} // End of fn write_resource_script.

/// Replaces the template's placeholders with the manifest path and the package version.
fn fill_template(template: &str, manifest_path: &Path) -> Result<String, String> {
    let version_text: String = required_env("CARGO_PKG_VERSION")?;
    let major: String = required_env("CARGO_PKG_VERSION_MAJOR")?;
    let minor: String = required_env("CARGO_PKG_VERSION_MINOR")?;
    let patch: String = required_env("CARGO_PKG_VERSION_PATCH")?;
    let version_numbers: String = format!("{major},{minor},{patch},0");
    let manifest_text: String = rc_path(manifest_path);
    let filled: String = template
        .replace("@MANIFEST@", &manifest_text)
        .replace("@VERSION_NUMBERS@", &version_numbers)
        .replace("@VERSION_TEXT@", &version_text);

    Ok(filled)
} // End of fn fill_template.

/// A path written as a resource-script string body (each backslash doubled).
fn rc_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
} // End of fn rc_path.

/// Reads an environment variable Cargo always sets for build scripts.
fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|failure| format!("{name} is not set: {failure}"))
} // End of fn required_env.
