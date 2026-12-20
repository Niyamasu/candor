//! Reports (part I): JSON with `schema_version` for programs, Markdown for people.
//!
//! The core never holds display text: Markdown rendering asks a [`MessageFormatter`] (the
//! front end's Fluent localizer) for every sentence.

pub mod execution_report;
pub mod html_report;
pub mod plan_report;
pub mod trends;

use candor_os::{Message, ToMessage};

/// The schema version written into every JSON report.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Renders Fluent messages to text (implemented by the CLI and GUI localizers).
pub trait MessageFormatter {
    /// The text of `message` in the user's locale.
    ///
    /// # Errors
    ///
    /// [`ReportError::Text`] when the message id or an argument is missing.
    fn format(&self, message: &Message) -> Result<String, ReportError>;

    /// The BCP 47 tag of the user's locale (the `lang` of HTML reports); `en-US`, the only
    /// shipped locale, unless the formatter knows better.
    fn language_tag(&self) -> String {
        DEFAULT_LANGUAGE_TAG.to_owned()
    } // End of fn language_tag.
} // End of trait MessageFormatter.

/// The language tag of the shipped text.
pub const DEFAULT_LANGUAGE_TAG: &str = "en-US";

/// A failure while rendering a report.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReportError {
    /// A message could not be rendered.
    #[error("message {id} could not be rendered")]
    Text {
        /// The message id.
        id: String,
    },
    /// JSON encoding failed.
    #[error("report could not be encoded: {0}")]
    Encode(String),
} // End of enum ReportError.

impl ToMessage for ReportError {
    fn to_message(&self) -> Message {
        match self {
            Self::Text { id } => {
                Message::new("records-report-error-text").with_arg("id", id.clone())
            }
            Self::Encode(_) => Message::new("records-report-error-encode"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for ReportError.
