//! The Fluent localizer as the core's [`MessageFormatter`], and the one way a front-end
//! message, error included, becomes text.

use candor_core::report::{MessageFormatter, ReportError};
use candor_os::{Message, ToMessage};

use crate::i18n::Localizer;

impl MessageFormatter for Localizer {
    fn format(&self, message: &Message) -> Result<String, ReportError> {
        Localizer::format(self, message).map_err(|_| ReportError::Text {
            id: message.id().to_owned(),
        })
    } // End of fn format.

    fn language_tag(&self) -> String {
        Localizer::language_tag(self)
    } // End of fn language_tag.
} // End of impl MessageFormatter for Localizer.

/// The text of `message`; when it cannot be rendered, its id (never an English `Display`
/// text), so a missing translation is visible and still names the message.
#[must_use]
pub fn render(localizer: &Localizer, message: &Message) -> String {
    let rendered = Localizer::format(localizer, message);

    rendered.unwrap_or_else(|_| message.id().to_owned())
} // End of fn render.

/// The text of any value with a Fluent message (errors, skip reasons, notes).
#[must_use]
pub fn render_value(localizer: &Localizer, value: &dyn ToMessage) -> String {
    let message: Message = value.to_message();

    render(localizer, &message)
} // End of fn render_value.

/// The text of message `id` with `(name, value)` arguments.
#[must_use]
pub fn line(localizer: &Localizer, id: &'static str, args: &[(&'static str, String)]) -> String {
    let message: Message = args
        .iter()
        .fold(Message::new(id), |message, (name, value)| {
            message.with_arg(*name, value.clone())
        });

    render(localizer, &message)
} // End of fn line.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localizer_formats_core_messages() {
        let localizer = Localizer::en_us().unwrap();
        let formatter: &dyn MessageFormatter = &localizer;
        let text = formatter.format(&Message::new("plan-risk-safe")).unwrap();

        assert_eq!(text, "Safe");
    } // End of fn localizer_formats_core_messages.

    #[test]
    fn missing_message_is_a_report_error_naming_the_id() {
        let localizer = Localizer::en_us().unwrap();
        let formatter: &dyn MessageFormatter = &localizer;
        let error = formatter.format(&Message::new("plan-Missing")).unwrap_err();

        assert!(matches!(error, ReportError::Text { id } if id == "plan-Missing"));
    } // End of fn missing_message_is_a_report_error_naming_the_id.

    #[test]
    fn unrenderable_text_falls_back_to_the_id() {
        let localizer = Localizer::en_us().unwrap();

        assert_eq!(
            render(&localizer, &Message::new("cli-Missing")),
            "cli-Missing"
        );
    } // End of fn unrenderable_text_falls_back_to_the_id.
} // End of mod tests.
