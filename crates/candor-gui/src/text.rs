//! The Fluent text of the graphical program: every `.ftl` file of `i18n/en-US`, the same files
//! the command line embeds, plus `gui.ftl` (PLAN.md "Internationalization").
//!
//! The frontend never holds display text of its own: it asks for [`GuiText::ui_strings`] once
//! (labels without arguments) and receives every other sentence already rendered inside the
//! view models.

use std::collections::BTreeMap;

use candor_os::{Message, MessageArg, ToMessage};
use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;

/// Every embedded en-US source, as (file name, content).
pub(crate) const EN_US_SOURCES: &[(&str, &str)] = &[
    ("gui.ftl", include_str!("../../../i18n/en-US/gui.ftl")),
    ("cli.ftl", include_str!("../../../i18n/en-US/cli.ftl")),
    ("care.ftl", include_str!("../../../i18n/en-US/care.ftl")),
    ("disks.ftl", include_str!("../../../i18n/en-US/disks.ftl")),
    (
        "elevated.ftl",
        include_str!("../../../i18n/en-US/elevated.ftl"),
    ),
    ("error.ftl", include_str!("../../../i18n/en-US/error.ftl")),
    (
        "execute.ftl",
        include_str!("../../../i18n/en-US/execute.ftl"),
    ),
    (
        "limitations.ftl",
        include_str!("../../../i18n/en-US/limitations.ftl"),
    ),
    (
        "os-clean.ftl",
        include_str!("../../../i18n/en-US/os-clean.ftl"),
    ),
    (
        "os-resources.ftl",
        include_str!("../../../i18n/en-US/os-resources.ftl"),
    ),
    (
        "os-storage.ftl",
        include_str!("../../../i18n/en-US/os-storage.ftl"),
    ),
    ("plan.ftl", include_str!("../../../i18n/en-US/plan.ftl")),
    (
        "privacy.ftl",
        include_str!("../../../i18n/en-US/privacy.ftl"),
    ),
    (
        "quarantine.ftl",
        include_str!("../../../i18n/en-US/quarantine.ftl"),
    ),
    (
        "records.ftl",
        include_str!("../../../i18n/en-US/records.ftl"),
    ),
    (
        "recovery.ftl",
        include_str!("../../../i18n/en-US/recovery.ftl"),
    ),
    (
        "resources.ftl",
        include_str!("../../../i18n/en-US/resources.ftl"),
    ),
    ("rules.ftl", include_str!("../../../i18n/en-US/rules.ftl")),
    (
        "schedule.ftl",
        include_str!("../../../i18n/en-US/schedule.ftl"),
    ),
    (
        "software.ftl",
        include_str!("../../../i18n/en-US/software.ftl"),
    ),
    (
        "startup.ftl",
        include_str!("../../../i18n/en-US/startup.ftl"),
    ),
    (
        "storage.ftl",
        include_str!("../../../i18n/en-US/storage.ftl"),
    ),
];

/// The prefix of the ids [`GuiText::ui_strings`] returns.
const UI_PREFIX: &str = "gui-";

/// A failure while loading or rendering text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TextError {
    /// The locale tag did not parse.
    #[error("locale {0} is not valid")]
    Locale(String),
    /// A `.ftl` file has syntax errors.
    #[error("{file} has {count} syntax errors")]
    Syntax {
        /// The file name.
        file: String,
        /// How many errors.
        count: usize,
    },
    /// A `.ftl` file defines an id another file already defines.
    #[error("{file} defines a message twice")]
    Duplicate {
        /// The file name.
        file: String,
    },
    /// No message has this id, or it has no value.
    #[error("no message has the id {0}")]
    Missing(String),
    /// The message could not be rendered (a missing argument, for example).
    #[error("message {0} could not be rendered")]
    Format(String),
} // End of enum TextError.

/// The message id of a text that did not load (it cannot be rendered, so it is shown as is).
pub const TEXT_ERROR_ID: &str = "gui-error-text";

impl ToMessage for TextError {
    fn to_message(&self) -> Message {
        Message::new(TEXT_ERROR_ID)
    } // End of fn to_message.
} // End of impl ToMessage for TextError.

/// The loaded Fluent bundle (thread-safe, shared by every command).
pub struct GuiText {
    bundle: FluentBundle<FluentResource>,
    ids: Vec<String>,
} // End of struct GuiText.

impl std::fmt::Debug for GuiText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuiText")
            .field("ids", &self.ids.len())
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for GuiText.

impl GuiText {
    /// Loads every embedded en-US file.
    ///
    /// # Errors
    ///
    /// [`TextError::Syntax`] or [`TextError::Duplicate`] for a broken file.
    pub fn en_us() -> Result<Self, TextError> {
        let language: LanguageIdentifier = "en-US"
            .parse()
            .map_err(|_| TextError::Locale("en-US".to_owned()))?;
        let mut bundle: FluentBundle<FluentResource> = FluentBundle::new_concurrent(vec![language]);
        let mut ids: Vec<String> = Vec::new();

        bundle.set_use_isolating(false);

        for (file, content) in EN_US_SOURCES {
            add_source(&mut bundle, file, content)?;
            ids.extend(defined_ids(content));
        } // End of for sources.

        Ok(Self { bundle, ids })
    } // End of fn en_us.

    /// Renders `message`.
    ///
    /// # Errors
    ///
    /// [`TextError::Missing`] for an unknown id, [`TextError::Format`] when an argument is
    /// missing.
    pub fn render(&self, message: &Message) -> Result<String, TextError> {
        let id: &str = message.id();
        let pattern = self
            .bundle
            .get_message(id)
            .and_then(|found| found.value())
            .ok_or_else(|| TextError::Missing(id.to_owned()))?;
        let args: FluentArgs<'static> = to_fluent_args(message);
        let mut errors = Vec::new();
        let text: String = self
            .bundle
            .format_pattern(pattern, Some(&args), &mut errors)
            .into_owned();
        let has_errors = !errors.is_empty();

        if has_errors {
            return Err(TextError::Format(id.to_owned()));
        } // End of if has_errors.

        Ok(text)
    } // End of fn render.

    /// Renders `message`, or returns its id when it cannot be rendered (so a missing text
    /// shows a stable id, never English `Display` text).
    #[must_use]
    pub fn render_or_id(&self, message: &Message) -> String {
        self.render(message)
            .unwrap_or_else(|_| message.id().to_owned())
    } // End of fn render_or_id.

    /// Every `gui-` message that renders without arguments, by id (the frontend's labels).
    #[must_use]
    pub fn ui_strings(&self) -> BTreeMap<String, String> {
        self.ids
            .iter()
            .filter(|id| id.starts_with(UI_PREFIX))
            .filter_map(|id| {
                let message = Message::new(id.clone());

                self.render(&message).ok().map(|text| (id.clone(), text))
            })
            .collect()
    } // End of fn ui_strings.
} // End of impl GuiText.

/// Parses one `.ftl` source and adds it to the bundle.
fn add_source(
    bundle: &mut FluentBundle<FluentResource>,
    file: &str,
    content: &str,
) -> Result<(), TextError> {
    let resource: FluentResource =
        FluentResource::try_new(content.to_owned()).map_err(|(_partial, errors)| {
            TextError::Syntax {
                file: file.to_owned(),
                count: errors.len(),
            }
        })?;

    bundle
        .add_resource(resource)
        .map_err(|_| TextError::Duplicate {
            file: file.to_owned(),
        })
} // End of fn add_source.

/// The message ids defined in Fluent `source` (lines `id = ...` at column 0).
fn defined_ids(source: &str) -> impl Iterator<Item = String> + '_ {
    source
        .lines()
        .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
        .filter_map(|line| line.split_once('='))
        .map(|(id, _)| id.trim().to_owned())
} // End of fn defined_ids.

/// Converts a message's arguments to Fluent arguments.
fn to_fluent_args(message: &Message) -> FluentArgs<'static> {
    let mut args = FluentArgs::new();

    for (name, value) in message.args() {
        let fluent_value: FluentValue<'static> = to_fluent_value(value);

        args.set(name.to_string(), fluent_value);
    } // End of for args.

    args
} // End of fn to_fluent_args.

/// Converts one argument value.
fn to_fluent_value(value: &MessageArg) -> FluentValue<'static> {
    match value {
        MessageArg::Text(text) => FluentValue::from(text.clone()),
        MessageArg::Integer(number) => FluentValue::from(*number),
        MessageArg::Unsigned(number) => FluentValue::from(*number),
        MessageArg::Decimal(number) => FluentValue::from(*number),
        // MessageArg is non_exhaustive; a future kind renders as its debug form until mapped.
        other => FluentValue::from(format!("{other:?}")),
    } // End of match value.
} // End of fn to_fluent_value.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_file_loads() {
        let text = GuiText::en_us().unwrap();

        assert!(text.ui_strings().contains_key("gui-app-title"));
    } // End of fn every_embedded_file_loads.

    #[test]
    fn unknown_id_is_missing() {
        let text = GuiText::en_us().unwrap();
        let error = text.render(&Message::new("test-missing-id")).unwrap_err();

        assert_eq!(error, TextError::Missing("test-missing-id".to_owned()));
    } // End of fn unknown_id_is_missing.

    #[test]
    fn render_or_id_renders_known_and_falls_back_to_unknown_ids() {
        let text = GuiText::en_us().unwrap();
        let known: String = text.render_or_id(&Message::new("gui-error-no-scan"));
        let unknown: String = text.render_or_id(&Message::new("test-missing-id"));

        assert_ne!(known, "gui-error-no-scan");
        assert_eq!(unknown, "test-missing-id");
    } // End of fn render_or_id_renders_known_and_falls_back_to_unknown_ids.

    #[test]
    fn text_error_has_its_own_message_id() {
        let error = TextError::Missing("x".to_owned());

        assert_eq!(error.to_message().id(), TEXT_ERROR_ID);
    } // End of fn text_error_has_its_own_message_id.

    #[test]
    fn every_ftl_file_on_disk_is_embedded() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../i18n/en-US");
        let mut on_disk: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".ftl"))
            .collect();
        let mut embedded: Vec<String> = EN_US_SOURCES
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();

        on_disk.sort();
        embedded.sort();
        assert_eq!(on_disk, embedded);
    } // End of fn every_ftl_file_on_disk_is_embedded.
} // End of mod tests.
