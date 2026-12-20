//! The one error type every Tauri command returns to the frontend.
//!
//! It carries the message id (stable, for tests and styling) and the text already rendered
//! through Fluent, so the frontend shows translated text and never English `Display` output.

use candor_os::{Message, ToMessage};
use serde::Serialize;

use crate::text::GuiText;

/// A command failure as the frontend receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("command failed with message {message_id}")]
pub struct GuiError {
    /// The Fluent message id.
    pub message_id: String,
    /// The rendered text (the id itself when it could not be rendered).
    pub text: String,
} // End of struct GuiError.

impl GuiError {
    /// Renders `error`'s message through `text`.
    #[must_use]
    pub fn new(text: &GuiText, error: &dyn ToMessage) -> Self {
        let message: Message = error.to_message();

        Self::from_message(text, &message)
    } // End of fn new.

    /// Renders `message` through `text`.
    #[must_use]
    pub fn from_message(text: &GuiText, message: &Message) -> Self {
        let message_id: String = message.id().to_owned();
        let rendered: String = text.render(message).unwrap_or_else(|_| message_id.clone());

        Self {
            message_id,
            text: rendered,
        }
    } // End of fn from_message.
} // End of impl GuiError.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_message_is_rendered() {
        let text = GuiText::en_us().unwrap();
        let error = GuiError::from_message(&text, &Message::new("gui-error-no-scan"));

        assert_eq!(error.message_id, "gui-error-no-scan");
        assert_ne!(error.text, error.message_id);
    } // End of fn known_message_is_rendered.

    #[test]
    fn unknown_message_falls_back_to_its_id() {
        let text = GuiText::en_us().unwrap();
        let error = GuiError::from_message(&text, &Message::new("test-missing-id"));

        assert_eq!(error.text, "test-missing-id");
    } // End of fn unknown_message_falls_back_to_its_id.
} // End of mod tests.
