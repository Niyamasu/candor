//! The Tauri commands, one module per page. Each command is a thin `#[tauri::command]` wrapper
//! over a plain function that takes `&GuiState` (or its parts), so tests call the plain
//! function with fakes and no WebView.
//!
//! The full list lives in [`crate::COMMANDS`]; `build.rs` and `capabilities/main.json` repeat it.

pub mod app;
pub mod plan;
pub mod privacy;
pub mod recover;
pub mod reports;
pub mod schedule;
pub mod session;
pub mod tree;
pub mod undo;

use candor_os::Message;

use crate::error::GuiError;
use crate::state::GuiState;

/// The message id of an action this build cannot carry out.
pub const UNAVAILABLE_ID: &str = "gui-error-unavailable";

/// The error returned for an action this build cannot carry out.
#[must_use]
pub fn unavailable(state: &GuiState) -> GuiError {
    let message = Message::new(UNAVAILABLE_ID);

    GuiError::from_message(&state.text, &message)
} // End of fn unavailable.
