//! Loads the Fluent `.ftl` files and renders [`Message`] and [`Limitation`] values.
//!
//! The en-US files are embedded at build time, so the program needs no data files beside it.
//! Message ids start with the prefix of their file: `cli-`, `limitation-`, `storage-`,
//! `resources-`, `os-storage-`, `os-resources-`.

use candor_os::{Limitation, Message, MessageArg};
use fluent_bundle::{FluentArgs, FluentBundle, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;

/// The locale of the embedded text.
pub const DEFAULT_LOCALE: &str = "en-US";

/// The embedded en-US files, by file name.
pub const EN_US_SOURCES: [(&str, &str); 21] = [
    ("cli.ftl", include_str!("../../../i18n/en-US/cli.ftl")),
    (
        "limitations.ftl",
        include_str!("../../../i18n/en-US/limitations.ftl"),
    ),
    (
        "storage.ftl",
        include_str!("../../../i18n/en-US/storage.ftl"),
    ),
    (
        "resources.ftl",
        include_str!("../../../i18n/en-US/resources.ftl"),
    ),
    (
        "os-storage.ftl",
        include_str!("../../../i18n/en-US/os-storage.ftl"),
    ),
    (
        "os-resources.ftl",
        include_str!("../../../i18n/en-US/os-resources.ftl"),
    ),
    ("error.ftl", include_str!("../../../i18n/en-US/error.ftl")),
    ("rules.ftl", include_str!("../../../i18n/en-US/rules.ftl")),
    ("plan.ftl", include_str!("../../../i18n/en-US/plan.ftl")),
    (
        "quarantine.ftl",
        include_str!("../../../i18n/en-US/quarantine.ftl"),
    ),
    (
        "execute.ftl",
        include_str!("../../../i18n/en-US/execute.ftl"),
    ),
    (
        "records.ftl",
        include_str!("../../../i18n/en-US/records.ftl"),
    ),
    (
        "os-clean.ftl",
        include_str!("../../../i18n/en-US/os-clean.ftl"),
    ),
    (
        "elevated.ftl",
        include_str!("../../../i18n/en-US/elevated.ftl"),
    ),
    ("care.ftl", include_str!("../../../i18n/en-US/care.ftl")),
    (
        "startup.ftl",
        include_str!("../../../i18n/en-US/startup.ftl"),
    ),
    (
        "software.ftl",
        include_str!("../../../i18n/en-US/software.ftl"),
    ),
    ("disks.ftl", include_str!("../../../i18n/en-US/disks.ftl")),
    (
        "recovery.ftl",
        include_str!("../../../i18n/en-US/recovery.ftl"),
    ),
    (
        "privacy.ftl",
        include_str!("../../../i18n/en-US/privacy.ftl"),
    ),
    (
        "schedule.ftl",
        include_str!("../../../i18n/en-US/schedule.ftl"),
    ),
];

/// A failure to load or render text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum I18nError {
    /// The locale tag is not a valid language identifier.
    #[error("invalid locale {0:?}")]
    InvalidLocale(String),
    /// A `.ftl` file has syntax errors.
    #[error("{file} has {count} syntax error(s), the first: {first}")]
    Syntax {
        /// The file name.
        file: String,
        /// How many errors.
        count: usize,
        /// The first error, as text.
        first: String,
    },
    /// A message id is defined twice across the files.
    #[error("{file} redefines an existing message: {detail}")]
    Duplicate {
        /// The file name.
        file: String,
        /// The Fluent error, as text.
        detail: String,
    },
    /// No message has this id.
    #[error("no message has the id {0:?}")]
    MissingMessage(String),
    /// The message exists but has no value (only attributes).
    #[error("message {0:?} has no value")]
    EmptyMessage(String),
    /// Rendering failed (for example a missing argument).
    #[error("message {id:?} could not be rendered: {detail}")]
    Format {
        /// The message id.
        id: String,
        /// The first Fluent error, as text.
        detail: String,
    },
} // End of enum I18nError.

/// A rendered limitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitationText {
    /// What cannot be done.
    pub what: String,
    /// Why.
    pub why: String,
    /// How to enable it, when there is a way.
    pub how_to_enable: Option<String>,
} // End of struct LimitationText.

/// Renders messages for one locale.
pub struct Localizer {
    bundle: FluentBundle<FluentResource>,
} // End of struct Localizer.

impl std::fmt::Debug for Localizer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Localizer")
            .field("locales", &self.bundle.locales)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl std::fmt::Debug for Localizer.

impl Localizer {
    /// Loads the embedded en-US text.
    ///
    /// # Errors
    ///
    /// [`I18nError::Syntax`] or [`I18nError::Duplicate`] when an embedded file is broken.
    pub fn en_us() -> Result<Self, I18nError> {
        Self::from_sources(DEFAULT_LOCALE, &EN_US_SOURCES)
    } // End of fn en_us.

    /// The BCP 47 tag of this localizer's locale, such as `en-US`.
    #[must_use]
    pub fn language_tag(&self) -> String {
        self.bundle
            .locales
            .first()
            .map_or_else(|| DEFAULT_LOCALE.to_owned(), ToString::to_string)
    } // End of fn language_tag.

    /// Loads `(file name, content)` pairs for `locale`.
    ///
    /// # Errors
    ///
    /// [`I18nError::InvalidLocale`], [`I18nError::Syntax`] or [`I18nError::Duplicate`].
    pub fn from_sources(locale: &str, sources: &[(&str, &str)]) -> Result<Self, I18nError> {
        let language: LanguageIdentifier = locale
            .parse()
            .map_err(|_| I18nError::InvalidLocale(locale.to_owned()))?;
        let mut bundle: FluentBundle<FluentResource> = FluentBundle::new(vec![language]);

        // Terminals show the Unicode isolation marks Fluent adds around arguments.
        bundle.set_use_isolating(false);

        for (file, content) in sources {
            add_source(&mut bundle, file, content)?;
        } // End of for sources.

        Ok(Self { bundle })
    } // End of fn from_sources.

    /// True when a message with this id exists.
    #[must_use]
    pub fn has_message(&self, id: &str) -> bool {
        self.bundle.has_message(id)
    } // End of fn has_message.

    /// Renders a message with its arguments.
    ///
    /// # Errors
    ///
    /// [`I18nError::MissingMessage`], [`I18nError::EmptyMessage`] or [`I18nError::Format`].
    pub fn format(&self, message: &Message) -> Result<String, I18nError> {
        let id: &str = message.id();
        let fluent_message = self
            .bundle
            .get_message(id)
            .ok_or_else(|| I18nError::MissingMessage(id.to_owned()))?;
        let pattern = fluent_message
            .value()
            .ok_or_else(|| I18nError::EmptyMessage(id.to_owned()))?;
        let args: FluentArgs<'_> = to_fluent_args(message);
        let mut errors = Vec::new();
        let text: String = self
            .bundle
            .format_pattern(pattern, Some(&args), &mut errors)
            .into_owned();

        match errors.first() {
            Some(first) => Err(I18nError::Format {
                id: id.to_owned(),
                detail: first.to_string(),
            }),
            None => Ok(text),
        } // End of match errors.
    } // End of fn format.

    /// Renders a message without arguments, falling back to the id itself when it cannot be
    /// rendered, so output never disappears. Tests guarantee every id used by code exists.
    #[must_use]
    pub fn text(&self, id: &str) -> String {
        let message = Message::new(id.to_owned());

        self.format(&message).unwrap_or_else(|_| id.to_owned())
    } // End of fn text.

    /// Renders the three parts of a limitation.
    ///
    /// # Errors
    ///
    /// The first error from [`Localizer::format`].
    pub fn format_limitation(&self, limitation: &Limitation) -> Result<LimitationText, I18nError> {
        let what: String = self.format(limitation.what())?;
        let why: String = self.format(limitation.why())?;
        let how_to_enable: Option<String> = limitation
            .how_to_enable()
            .map(|how| self.format(how))
            .transpose()?;

        Ok(LimitationText {
            what,
            why,
            how_to_enable,
        })
    } // End of fn format_limitation.
} // End of impl Localizer.

/// Parses one `.ftl` source and adds it to the bundle.
fn add_source(
    bundle: &mut FluentBundle<FluentResource>,
    file: &str,
    content: &str,
) -> Result<(), I18nError> {
    let resource: FluentResource =
        FluentResource::try_new(content.to_owned()).map_err(|(_partial, errors)| {
            I18nError::Syntax {
                file: file.to_owned(),
                count: errors.len(),
                first: errors.first().map(ToString::to_string).unwrap_or_default(),
            }
        })?;

    bundle
        .add_resource(resource)
        .map_err(|errors| I18nError::Duplicate {
            file: file.to_owned(),
            detail: errors.first().map(ToString::to_string).unwrap_or_default(),
        })
} // End of fn add_source.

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
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    /// The id prefixes that mark a string literal as a Fluent message id.
    const ID_PREFIXES: [&str; 21] = [
        "privacy-",
        "schedule-",
        "cli-",
        "care-",
        "startup-",
        "software-",
        "disks-",
        "error-",
        "rules-",
        "plan-",
        "quarantine-",
        "execute-",
        "records-",
        "os-clean-",
        "elevated-",
        "limitation-",
        "storage-",
        "resources-",
        "os-storage-",
        "os-resources-",
        "gui-",
    ];

    /// Prefixed literals that are not message ids: the history kind names stored in the
    /// database (`history/codec.rs`) and a plan id in a core unit test.
    /// Literals shaped like message ids that are not: argument ids and test sandbox names.
    const NOT_MESSAGE_IDS: [&str; 22] = [
        "care-change",
        "care-undo",
        "care-1",
        "plan-only",
        "plan-invented",
        "gui-plan-unknown-id",
        "gui-plan-wrong-hash",
        "gui-plan-dry-run",
        "gui-plan-review",
        "gui-plan-deselected",
        "gui-plan-empty",
        "gui-plan-dry-run-first",
        "gui-plan-dry-run-order",
        "gui-recover-same-volume",
        "gui-recover-other-disk",
        "gui-recover-dry-run-first",
        "gui-recover-refusals",
        "gui-report-html",
        "gui-report-trends",
        "gui-undo-quarantine",
        "gui-undo-recycle",
        "gui-undo-unknown",
    ];

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
    } // End of fn workspace_root.

    /// Every `.ftl` file under `i18n/en-US`, as (file name, content).
    fn all_ftl_files() -> Vec<(String, String)> {
        let folder: PathBuf = workspace_root().join("i18n").join("en-US");
        let mut files: Vec<(String, String)> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "ftl"))
            .map(|path| read_named(&path))
            .collect();

        files.sort();
        files
    } // End of fn all_ftl_files.

    /// Reads a file as (file name, content).
    fn read_named(path: &Path) -> (String, String) {
        let name: String = path.file_name().unwrap().to_string_lossy().into_owned();
        let content: String = std::fs::read_to_string(path).unwrap();

        (name, content)
    } // End of fn read_named.

    /// Every `.rs` file under `crates/` and `xtask/`.
    fn all_rust_files() -> Vec<PathBuf> {
        let root: PathBuf = workspace_root();
        let mut pending: Vec<PathBuf> = vec![root.join("crates"), root.join("xtask")];
        let mut files: Vec<PathBuf> = Vec::new();

        while let Some(folder) = pending.pop() {
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path: PathBuf = entry.unwrap().path();
                let is_rust = path.extension().is_some_and(|ext| ext == "rs");

                // Integration tests and `*_tests.rs` modules use made-up ids on purpose.
                let is_test_code = path.file_name().is_some_and(|name| {
                    name == "tests" || name.to_string_lossy().ends_with("_tests.rs")
                });

                if is_test_code {
                    continue;
                } else if path.is_dir() {
                    pending.push(path);
                } else if is_rust {
                    files.push(path);
                } // End of if is_test_code.
            } // End of for entry.
        } // End of while let folder.

        files
    } // End of fn all_rust_files.

    /// Message ids written as string literals in `source`.
    fn ids_in(source: &str) -> BTreeSet<String> {
        let mut ids: BTreeSet<String> = BTreeSet::new();

        for prefix in ID_PREFIXES {
            let needle: String = format!("\"{prefix}");

            for (start, _) in source.match_indices(&needle) {
                let rest: &str = &source[start + 1..];
                let length: usize = rest
                    .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
                    .unwrap_or(rest.len());
                let candidate: &str = &rest[..length];
                let is_closed = rest[length..].starts_with('"');
                // A literal ending in '-' is the start of an id built at run time, not an id.
                let has_body = candidate.len() > prefix.len() && !candidate.ends_with('-');

                if is_closed && has_body {
                    ids.insert(candidate.to_owned());
                } // End of if is_closed and has_body.
            } // End of for match.
        } // End of for prefix.

        ids
    } // End of fn ids_in.

    /// The message ids defined in Fluent `source` (lines `id = ...` at column 0).
    fn defined_ids(source: &str) -> Vec<String> {
        source
            .lines()
            .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
            .filter_map(|line| line.split_once('='))
            .map(|(id, _)| id.trim().to_owned())
            .collect()
    } // End of fn defined_ids.

    /// The prefix every id in `file` must start with.
    fn prefix_of(file: &str) -> String {
        let stem: &str = file.trim_end_matches(".ftl");
        let singular: &str = if stem == "limitations" {
            "limitation"
        } else {
            stem
        };

        format!("{singular}-")
    } // End of fn prefix_of.

    #[test]
    fn embedded_text_loads() {
        let localizer = Localizer::en_us().unwrap();

        assert!(localizer.has_message("cli-about"));
    } // End of fn embedded_text_loads.

    #[test]
    fn every_ftl_file_is_embedded_except_the_gui_file() {
        let on_disk: BTreeSet<String> = all_ftl_files().into_iter().map(|(name, _)| name).collect();
        let mut embedded: BTreeSet<String> = EN_US_SOURCES
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();

        embedded.insert("gui.ftl".to_owned());

        assert_eq!(on_disk, embedded);
    } // End of fn every_ftl_file_is_embedded_except_the_gui_file.

    #[test]
    fn every_id_starts_with_its_file_prefix() {
        for (file, content) in all_ftl_files() {
            let prefix: String = prefix_of(&file);

            for id in defined_ids(&content) {
                assert!(
                    id.starts_with(&prefix),
                    "{file}: {id} must start with {prefix}"
                );
            } // End of for id.
        } // End of for file.
    } // End of fn every_id_starts_with_its_file_prefix.

    #[test]
    fn every_message_id_used_by_code_exists() {
        let sources: Vec<(String, String)> = all_ftl_files();
        let borrowed: Vec<(&str, &str)> = sources
            .iter()
            .map(|(name, content)| (name.as_str(), content.as_str()))
            .collect();
        let localizer = Localizer::from_sources(DEFAULT_LOCALE, &borrowed).unwrap();
        let mut missing: Vec<String> = Vec::new();

        for file in all_rust_files() {
            let source: String = std::fs::read_to_string(&file).unwrap();

            for id in ids_in(&source) {
                let is_missing =
                    !localizer.has_message(&id) && !NOT_MESSAGE_IDS.contains(&id.as_str());

                if is_missing {
                    missing.push(format!("{}: {id}", file.display()));
                } // End of if is_missing.
            } // End of for id.
        } // End of for file.

        assert!(missing.is_empty(), "message ids without text: {missing:#?}");
    } // End of fn every_message_id_used_by_code_exists.

    #[test]
    fn id_scanner_finds_only_closed_prefixed_literals() {
        let source = r#"let a = "cli-about"; let b = "cli-"; let c = "other-x"; "storage-x y""#;

        let ids: Vec<String> = ids_in(source).into_iter().collect();

        assert_eq!(ids, vec!["cli-about".to_owned()]);
    } // End of fn id_scanner_finds_only_closed_prefixed_literals.

    #[test]
    fn arguments_and_limitations_render() {
        let localizer = Localizer::en_us().unwrap();
        let limitation = candor_core::limitation::tree_capacity(7);

        let text = localizer.format_limitation(&limitation).unwrap();

        assert_eq!(text.what, "The scan stopped adding entries after 7 items.");
        assert!(text.how_to_enable.is_some());
    } // End of fn arguments_and_limitations_render.

    #[test]
    fn missing_ids_and_arguments_are_errors() {
        let localizer = Localizer::en_us().unwrap();
        let unknown = Message::new("test-missing");
        let without_arg = Message::new("limitation-tree-capacity-what");

        assert!(matches!(
            localizer.format(&unknown),
            Err(I18nError::MissingMessage(_))
        ));
        assert!(matches!(
            localizer.format(&without_arg),
            Err(I18nError::Format { .. })
        ));
        assert_eq!(localizer.text("test-missing"), "test-missing");
    } // End of fn missing_ids_and_arguments_are_errors.
} // End of mod tests.
