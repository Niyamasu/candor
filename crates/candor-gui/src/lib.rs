//! The Candor graphical program: a thin Tauri 2 layer over `candor-core` (PLAN.md "Graphical
//! interface options").
//!
//! - [`commands`]: one module per page; each Tauri command maps an IPC call to a core call and
//!   the result to a view model. The OS services arrive through [`state::GuiState`], built by
//!   [`run`] (the composition root); the only files this crate writes are its own settings
//!   (`config.toml`) and start log in the data folder, and WebView2 keeps its user data in
//!   [`WEBVIEW_DIR`] there (so a portable copy writes nothing under `%LOCALAPPDATA%`).
//! - [`text`]: the Fluent text shared with the command line; [`error`]: the error every command
//!   returns, already translated.
//! - Security: one capability (`capabilities/main.json`) grants exactly [`COMMANDS`], a strict
//!   CSP allows no remote content, and there is no updater and no network plugin (rule 9).
//! - Start-up failures: [`run`] returns a [`StartError`] whose message is already rendered;
//!   `main` writes it to [`START_LOG_FILE`] in the data folder with [`write_start_log`],
//!   because a windowed program has no console.

#![forbid(unsafe_code)]

pub mod commands;
pub mod error;
pub mod state;
pub mod text;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use candor_core::data_location::{DataLocation, PORTABLE_MARKER, resolve_data_location};
use candor_os::{Message, ToMessage};

use crate::error::GuiError;
use crate::state::GuiState;
use crate::text::GuiText;

/// Every Tauri command, in the order of `build.rs`; the capability grants each one.
pub const COMMANDS: &[&str] = &[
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

/// The built-in rule set, the same file the command line embeds.
pub const BUILT_IN_RULES: &str = include_str!("../../../rules/windows-core.toml");

/// The command-line program every scheduled task starts; it ships beside `candor-gui.exe`.
pub const CLI_PROGRAM: &str = "candor.exe";

/// The file in the data folder that holds the last start-up failure (replaced on each one).
pub const START_LOG_FILE: &str = "start.log";

/// The message id of a data folder that could not be found.
pub const START_ERROR_ID: &str = "gui-error-start";

/// The label of the only window (created in `setup`, not by Tauri, so it gets its data folder).
pub const MAIN_WINDOW: &str = "main";

/// The WebView2 user-data folder's name inside Candor's data folder.
pub const WEBVIEW_DIR: &str = "webview";

/// The message id of a window that could not be shown.
pub const WINDOW_ERROR_ID: &str = "gui-error-window";

/// Why the program could not start; every variant's message is rendered by
/// [`StartError::report`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The embedded text did not load (reported by its message id, since no text loaded).
    #[error(transparent)]
    Text(#[from] text::TextError),
    /// The state could not be built (rendered message).
    #[error("the program state could not be built")]
    State(GuiError),
    /// Tauri failed to start or stopped with an error (rendered `gui-error-window`; Tauri's
    /// own English text is not kept).
    #[error("the window could not be shown")]
    Tauri(GuiError),
} // End of enum StartError.

impl StartError {
    /// The rendered message of this failure.
    #[must_use]
    pub fn report(&self) -> GuiError {
        match self {
            Self::Text(failure) => {
                let message_id: String = failure.to_message().id().to_owned();

                GuiError {
                    text: message_id.clone(),
                    message_id,
                }
            }
            Self::State(report) | Self::Tauri(report) => report.clone(),
        } // End of match self.
    } // End of fn report.
} // End of impl StartError.

/// Builds the state with the Windows services and runs the window until it closes.
///
/// # Errors
///
/// [`StartError`] when the text, the state or the window cannot be set up.
pub fn run() -> Result<(), StartError> {
    let text: GuiText = GuiText::en_us()?;
    let window_failure: GuiError = GuiError::from_message(&text, &Message::new(WINDOW_ERROR_ID));
    let state: GuiState = windows_state(text)?;
    let webview_dir: PathBuf = webview_data_dir(state.data.dir());
    let setup_failure: GuiError = window_failure.clone();
    let builder = tauri::Builder::default()
        .manage(state)
        .setup(move |app| create_main_window(app, webview_dir, setup_failure));
    // The Privacy page's OS services are their own managed state (its commands take
    // `State<'_, PrivacyServices>`); they exist only on Windows.
    #[cfg(windows)]
    let builder = builder.manage(commands::privacy::PrivacyServices::windows());

    builder
        .invoke_handler(tauri::generate_handler![
            commands::app::ui_text,
            commands::app::app_info,
            commands::tree::scan_start,
            commands::tree::tree_page,
            commands::plan::plan_build,
            commands::plan::plan_execute,
            commands::undo::undo_list,
            commands::undo::undo_restore,
            commands::recover::recover_list,
            commands::recover::recover_files,
            commands::reports::report_html,
            commands::reports::type_trends,
            commands::schedule::schedule_get,
            commands::schedule::schedule_set,
            commands::privacy::privacy_items,
            commands::privacy::privacy_open_page,
            commands::privacy::privacy_plan,
        ])
        .run(tauri::generate_context!())
        .map_err(|_| StartError::Tauri(window_failure))
} // End of fn run.

/// The WebView2 user-data folder inside Candor's data folder `data_dir`, so a portable copy
/// keeps its browser data beside the executable too (Tauri's default is a folder named after
/// the identifier under `%LOCALAPPDATA%`).
#[must_use]
pub fn webview_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(WEBVIEW_DIR)
} // End of fn webview_data_dir.

/// Creates the window labelled [`MAIN_WINDOW`] from its configuration (`"create": false` in
/// `tauri.conf.json`), with its WebView2 data in `webview_dir`.
fn create_main_window(
    app: &mut tauri::App,
    webview_dir: PathBuf,
    failure: GuiError,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(config) = main_window_config(&app.config().app.windows) else {
        return Err(Box::new(failure));
    }; // End of let-else config.

    // Tauri's own English error text is dropped on purpose: the rendered window message
    // replaces it, and `run` maps every Tauri failure to that message anyway.
    tauri::WebviewWindowBuilder::from_config(app.handle(), &config)
        .and_then(|builder| builder.data_directory(webview_dir).build())
        .map(|_| ())
        .map_err(|_| Box::new(failure).into())
} // End of fn create_main_window.

/// The configuration of the window labelled [`MAIN_WINDOW`].
fn main_window_config(
    windows: &[tauri::utils::config::WindowConfig],
) -> Option<tauri::utils::config::WindowConfig> {
    windows
        .iter()
        .find(|window| window.label == MAIN_WINDOW)
        .cloned()
} // End of fn main_window_config.

/// Writes `failure`'s rendered message to [`START_LOG_FILE`] in the data folder of this
/// executable.
///
/// # Errors
///
/// [`std::io::Error`] of kind `NotFound` when the data folder cannot be found, or the write
/// error.
pub fn write_start_log(failure: &StartError) -> std::io::Result<PathBuf> {
    let Some(data) = current_data_location() else {
        return Err(std::io::Error::from(ErrorKind::NotFound));
    }; // End of let-else data.

    write_start_log_in(data.dir(), failure)
} // End of fn write_start_log.

/// Writes `failure`'s rendered message to [`START_LOG_FILE`] in `data_dir` (created when
/// missing), replacing an older log so the file stays one failure long. The file holds the
/// Unix time and message id on the first line and the rendered text on the second.
///
/// # Errors
///
/// [`std::io::Error`] when the folder or the file cannot be written.
pub fn write_start_log_in(data_dir: &Path, failure: &StartError) -> std::io::Result<PathBuf> {
    let report: GuiError = failure.report();
    let content: String = start_log_content(&report, unix_seconds());
    let path: PathBuf = data_dir.join(START_LOG_FILE);

    std::fs::create_dir_all(data_dir)?;
    std::fs::write(&path, content)?;
    Ok(path)
} // End of fn write_start_log_in.

/// The start log text of `report` at `seconds` since the Unix epoch.
fn start_log_content(report: &GuiError, seconds: u64) -> String {
    format!("{seconds} {}\r\n{}\r\n", report.message_id, report.text)
} // End of fn start_log_content.

/// Seconds since the Unix epoch (0 when the clock is before it).
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
} // End of fn unix_seconds.

/// The data folder of the running executable, if its folder and the profile are known.
fn current_data_location() -> Option<DataLocation> {
    let dir: PathBuf = exe_dir()?;

    data_location_for(&dir)
} // End of fn current_data_location.

/// The folder of the running executable.
fn exe_dir() -> Option<PathBuf> {
    let exe: PathBuf = std::env::current_exe().ok()?;

    exe.parent().map(Path::to_path_buf)
} // End of fn exe_dir.

/// The data folder for an executable in `exe_dir`: portable with the marker beside it,
/// otherwise under `%LOCALAPPDATA%`.
fn data_location_for(exe_dir: &Path) -> Option<DataLocation> {
    let local_app_data: PathBuf = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    let has_marker: bool = exe_dir.join(PORTABLE_MARKER).is_file();

    Some(resolve_data_location(exe_dir, has_marker, &local_app_data))
} // End of fn data_location_for.

/// The state with the Windows services (the composition root).
#[cfg(windows)]
fn windows_state(text: GuiText) -> Result<GuiState, StartError> {
    use candor_os_windows::tasks::WindowsTaskStore;
    use candor_os_windows::walker::WindowsVolumeSource;

    use crate::commands::session::ActionSession;
    use crate::state::ScheduleServices;

    let Some(dir) = exe_dir() else {
        return Err(start_failure(&text, START_ERROR_ID));
    }; // End of let-else dir.
    let Some(data) = data_location_for(&dir) else {
        return Err(start_failure(&text, START_ERROR_ID));
    }; // End of let-else data.
    let rules: candor_rules::RuleSet = built_in_rules(&text)?;
    let schedule = ScheduleServices {
        tasks: Box::new(WindowsTaskStore::new()),
        cli_program: dir.join(CLI_PROGRAM),
        rules,
    };
    let volume = Box::new(WindowsVolumeSource::new());
    let state = GuiState::new(text, data, volume, ActionSession::new());

    Ok(state.with_schedule(schedule))
} // End of fn windows_state.

/// Candor's services exist only on Windows.
#[cfg(not(windows))]
fn windows_state(text: GuiText) -> Result<GuiState, StartError> {
    Err(start_failure(&text, START_ERROR_ID))
} // End of fn windows_state.

/// The built-in rule set, or a start failure with the rule error's message.
#[cfg(windows)]
fn built_in_rules(text: &GuiText) -> Result<candor_rules::RuleSet, StartError> {
    candor_rules::load_rule_set(BUILT_IN_RULES).map_err(|failure| {
        let error = candor_core::CoreError::from(failure);

        StartError::State(GuiError::new(text, &error))
    })
} // End of fn built_in_rules.

/// A start failure with the rendered message `id`.
fn start_failure(text: &GuiText, id: &'static str) -> StartError {
    let message = Message::new(id);

    StartError::State(GuiError::from_message(text, &message))
} // End of fn start_failure.

#[cfg(test)]
mod tests {
    use super::*;

    /// The crate folder.
    fn crate_dir() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
    } // End of fn crate_dir.

    /// A JSON file of the crate.
    fn json(relative: &str) -> serde_json::Value {
        let text = std::fs::read_to_string(crate_dir().join(relative)).unwrap();

        serde_json::from_str(&text).unwrap()
    } // End of fn json.

    #[test]
    fn commands_and_capabilities_match() {
        let build_script = std::fs::read_to_string(crate_dir().join("build.rs")).unwrap();
        let capability =
            std::fs::read_to_string(crate_dir().join("capabilities/main.json")).unwrap();
        let library = std::fs::read_to_string(crate_dir().join("src/lib.rs")).unwrap();

        for command in COMMANDS {
            let permission = format!("\"allow-{}\"", command.replace('_', "-"));
            let handler = format!("::{command},");
            let listed = format!("\"{command}\"");

            assert_eq!(
                build_script.matches(&listed).count(),
                1,
                "{command} in build.rs"
            );
            assert_eq!(
                capability.matches(&permission).count(),
                1,
                "{command} granted"
            );
            assert_eq!(library.matches(&handler).count(), 1, "{command} registered");
        } // End of for command.

        let granted: usize = capability.matches("\"allow-").count();

        assert_eq!(
            granted,
            COMMANDS.len(),
            "the capability grants more than the commands"
        );
    } // End of fn commands_and_capabilities_match.

    #[test]
    fn the_only_capability_grants_only_app_commands_to_the_only_window() {
        let capability = json("capabilities/main.json");
        let permissions: Vec<&str> = capability["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|permission| permission.as_str().unwrap())
            .collect();
        let capability_files: usize = std::fs::read_dir(crate_dir().join("capabilities"))
            .unwrap()
            .count();

        assert_eq!(capability_files, 1, "exactly one capability file");
        assert_eq!(capability["identifier"], "main");
        assert_eq!(capability["windows"], serde_json::json!(["main"]));
        assert_eq!(capability["local"], true);
        assert!(capability.get("remote").is_none(), "no remote block");
        assert!(capability.get("platforms").is_none());
        assert_eq!(permissions.len(), COMMANDS.len());
        assert!(
            permissions
                .iter()
                .all(|permission| permission.starts_with("allow-")),
            "only allow-<command> permissions: {permissions:?}"
        );
        assert!(
            permissions
                .iter()
                .all(|permission| !permission.contains(':')),
            "no plugin or core permission: {permissions:?}"
        );
    } // End of fn the_only_capability_grants_only_app_commands_to_the_only_window.

    #[test]
    fn the_configuration_has_exactly_one_window_and_one_capability() {
        let config = json("tauri.conf.json");
        let windows = config["app"]["windows"].as_array().unwrap();

        assert_eq!(windows.len(), 1, "exactly one window");
        assert_eq!(windows[0]["label"], "main");
        assert!(
            windows[0].get("url").is_none(),
            "the window loads only the bundled page"
        );
        assert_eq!(
            config["app"]["security"]["capabilities"],
            serde_json::json!(["main"])
        );
    } // End of fn the_configuration_has_exactly_one_window_and_one_capability.

    #[test]
    fn the_main_window_is_created_in_setup_with_its_data_in_the_data_folder() {
        let config = json("tauri.conf.json");
        let window = &config["app"]["windows"][0];
        let parsed: Vec<tauri::utils::config::WindowConfig> =
            serde_json::from_value(config["app"]["windows"].clone()).unwrap();
        let data_dir = Path::new(r"D:\Portable\Candor\data");

        assert_eq!(
            window["create"], false,
            "Tauri must not create the window with its default data folder"
        );
        assert_eq!(
            main_window_config(&parsed).map(|found| found.label),
            Some(MAIN_WINDOW.to_owned())
        );
        assert!(main_window_config(&[]).is_none());
        assert_eq!(webview_data_dir(data_dir), data_dir.join(WEBVIEW_DIR));
        assert!(webview_data_dir(data_dir).starts_with(data_dir));
    } // End of fn the_main_window_is_created_in_setup_with_its_data_in_the_data_folder.

    #[test]
    fn start_failure_reports_the_rendered_message() {
        let text = GuiText::en_us().unwrap();
        let failure = start_failure(&text, START_ERROR_ID);
        let report = failure.report();

        assert_eq!(report.message_id, START_ERROR_ID);
        assert_ne!(report.text, START_ERROR_ID, "rendered, not the bare id");
    } // End of fn start_failure_reports_the_rendered_message.

    #[test]
    fn text_failure_reports_its_id_not_english_display_text() {
        let failure = StartError::Text(text::TextError::Syntax {
            file: "gui.ftl".to_owned(),
            count: 3,
        });
        let report = failure.report();

        assert_eq!(report.message_id, text::TEXT_ERROR_ID);
        assert_eq!(report.text, text::TEXT_ERROR_ID);
        assert!(!report.text.contains("syntax"));
    } // End of fn text_failure_reports_its_id_not_english_display_text.

    #[test]
    fn start_log_content_has_time_id_and_text() {
        let report = GuiError {
            message_id: "gui-error-window".to_owned(),
            text: "rendered".to_owned(),
        };

        assert_eq!(
            start_log_content(&report, 42),
            "42 gui-error-window\r\nrendered\r\n"
        );
    } // End of fn start_log_content_has_time_id_and_text.

    #[cfg(windows)]
    #[test]
    fn built_in_rules_load() {
        let text = GuiText::en_us().unwrap();

        assert!(built_in_rules(&text).is_ok());
    } // End of fn built_in_rules_load.
} // End of mod tests.
