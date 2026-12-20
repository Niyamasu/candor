//! Builds the Tauri context of `candor-gui.exe`.
//!
//! - Declares every app command in the app manifest, so Tauri generates one `allow-<command>`
//!   permission each and a capability must grant it by name (PLAN.md "Trust boundary").
//! - When the frontend has not been built (`frontend/dist/index.html` missing, as in the Rust-only
//!   CI jobs), copies `frontend-fallback/index.html` there so the crate still compiles; the gui
//!   and release jobs run `npm run build` first and ship the real frontend.

#![forbid(unsafe_code)]

use std::path::Path;

/// Every Tauri command of `candor-gui`, in the order of `candor_gui::COMMANDS`.
///
/// Keep in step with `src/lib.rs` (`COMMANDS` and `generate_handler!`) and
/// `capabilities/main.json`; the `commands_and_capabilities_match` test checks all three.
const COMMANDS: &[&str] = &[
    "ui_text",
    "app_info",
    "scan_start",
    "tree_page",
    "plan_build",
    "plan_execute",
    "undo_list",
    "undo_restore",
    "recover_list",
    "recover_files",
    "report_html",
    "type_trends",
    "schedule_get",
    "schedule_set",
    "privacy_items",
    "privacy_open_page",
    "privacy_plan",
];

/// The built frontend entry page.
const DIST_INDEX: &str = "frontend/dist/index.html";

/// The page used when the frontend has not been built.
const FALLBACK_INDEX: &str = "frontend-fallback/index.html";

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed={FALLBACK_INDEX}");
    println!("cargo:rerun-if-changed={DIST_INDEX}");
    println!("cargo:rerun-if-changed=capabilities");
    println!("cargo:rerun-if-changed=tauri.conf.json");

    ensure_frontend_dist()?;

    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    let attributes = tauri_build::Attributes::new().app_manifest(manifest);

    tauri_build::try_build(attributes)
        .map_err(|failure| format!("tauri build step failed: {failure:#}"))
} // End of fn main.

/// Copies the fallback page into `frontend/dist` when no built frontend is there.
fn ensure_frontend_dist() -> Result<(), String> {
    let dist_index: &Path = Path::new(DIST_INDEX);
    let is_built = dist_index.is_file();

    if is_built {
        return Ok(());
    } // End of if is_built.

    let dist_dir: &Path = dist_index
        .parent()
        .ok_or_else(|| format!("{DIST_INDEX} has no parent folder"))?;

    std::fs::create_dir_all(dist_dir)
        .map_err(|failure| format!("could not create {}: {failure}", dist_dir.display()))?;
    std::fs::copy(FALLBACK_INDEX, dist_index)
        .map_err(|failure| format!("could not copy {FALLBACK_INDEX}: {failure}"))?;

    Ok(())
} // End of fn ensure_frontend_dist.
