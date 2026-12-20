//! Extension lists from browser profile JSON (read-only; PLAN.md D.1).
//!
//! Chromium (`Preferences`, `Secure Preferences`): the object `extensions.settings`, keyed by
//! extension id, whose values may hold `manifest.name`, `manifest.version`, `state`
//! (1 enabled), `disable_reasons`, `from_webstore`, `location` and `path`. Firefox
//! (`extensions.json`): the array `addons` with `id`, `defaultLocale.name`, `version`,
//! `active`, `location` and `path`. Unknown fields are ignored; a field of the wrong type is
//! treated as absent, never as an error. A missing or wrong-typed extension list gives an
//! empty list; a document whose root is not an object is [`FormatError::Invalid`].
//!
//! Chromium's enabled state: `state` (1 enabled, anything else disabled) when it is a number;
//! otherwise `disable_reasons` (enabled when 0 or an empty array); otherwise unknown. Newer
//! Chromium versions dropped `state`, so `None` is common and is reported as "unknown".
//!
//! JSON nesting is bounded by `serde_json`'s recursion limit (128), and the input by
//! [`MAX_JSON_BYTES`], so no document can exhaust the stack or memory.

use serde_json::{Map, Value};

use crate::format_error::FormatError;

/// The largest JSON document accepted.
pub const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;

/// The format name for Chromium documents.
const CHROMIUM_FORMAT: &str = "chromium preferences";

/// The format name for Firefox documents.
const FIREFOX_FORMAT: &str = "firefox extensions";

/// Chromium's `state` value for an enabled extension.
const CHROMIUM_STATE_ENABLED: u64 = 1;

/// One extension.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtensionRecord {
    /// The extension id.
    pub id: String,
    /// The display name, when present.
    pub name: Option<String>,
    /// The version, when present.
    pub version: Option<String>,
    /// Enabled, when the profile says.
    pub enabled: Option<bool>,
    /// Installed from the browser's store, when the profile says.
    pub from_store: Option<bool>,
    /// The install location code or name, as text.
    pub location: Option<String>,
    /// The extension folder, as stored.
    pub path: Option<String>,
} // End of struct ExtensionRecord.

/// Extracts the extensions of a Chromium `Preferences` or `Secure Preferences` document,
/// ordered by extension id.
///
/// # Errors
///
/// [`FormatError::TooLarge`] above [`MAX_JSON_BYTES`], [`FormatError::Malformed`] for invalid
/// JSON, [`FormatError::Invalid`] when the root is not an object.
pub fn chromium_extensions(json: &[u8]) -> Result<Vec<ExtensionRecord>, FormatError> {
    let root: Map<String, Value> = parse_root(json, CHROMIUM_FORMAT)?;
    let settings: Option<&Map<String, Value>> = root
        .get("extensions")
        .and_then(|extensions| extensions.get("settings"))
        .and_then(Value::as_object);
    let records: Vec<ExtensionRecord> = settings
        .into_iter()
        .flatten()
        .map(|(id, entry)| chromium_record(id, entry))
        .collect();

    Ok(records)
} // End of fn chromium_extensions.

/// Extracts the add-ons of a Firefox `extensions.json` document, in document order. Entries
/// without a string `id` are skipped.
///
/// # Errors
///
/// [`FormatError::TooLarge`] above [`MAX_JSON_BYTES`], [`FormatError::Malformed`] for invalid
/// JSON, [`FormatError::Invalid`] when the root is not an object.
pub fn firefox_extensions(json: &[u8]) -> Result<Vec<ExtensionRecord>, FormatError> {
    let root: Map<String, Value> = parse_root(json, FIREFOX_FORMAT)?;
    let addons: Option<&Vec<Value>> = root.get("addons").and_then(Value::as_array);
    let records: Vec<ExtensionRecord> = addons
        .into_iter()
        .flatten()
        .filter_map(firefox_record)
        .collect();

    Ok(records)
} // End of fn firefox_extensions.

/// Checks the size, parses the JSON and requires an object at the root.
fn parse_root(json: &[u8], format: &'static str) -> Result<Map<String, Value>, FormatError> {
    let size: usize = json.len();
    let is_too_large = size > MAX_JSON_BYTES;

    if is_too_large {
        return Err(FormatError::TooLarge {
            format,
            size,
            limit: MAX_JSON_BYTES,
        });
    } // End of if is_too_large.

    let value: Value = serde_json::from_slice(json).map_err(|error| FormatError::Malformed {
        format,
        offset: error_offset(json, &error),
    })?;

    match value {
        Value::Object(root) => Ok(root),
        _ => Err(FormatError::Invalid {
            format,
            field: "root",
        }),
    } // End of match value.
} // End of fn parse_root.

/// The byte offset of a `serde_json` error, from its 1-based line and column; 0 when the
/// error has no position.
fn error_offset(json: &[u8], error: &serde_json::Error) -> usize {
    let line: usize = error.line();
    let column: usize = error.column();
    let has_position = line > 0;

    if has_position {
        let line_start: usize = line_start_offset(json, line);
        let offset: usize = line_start.saturating_add(column.saturating_sub(1));

        offset.min(json.len())
    } else {
        0
    } // End of if has_position.
} // End of fn error_offset.

/// The offset of the first byte of 1-based `line`.
fn line_start_offset(json: &[u8], line: usize) -> usize {
    let newlines_to_skip: usize = line.saturating_sub(1);
    let is_first_line = newlines_to_skip == 0;

    if is_first_line {
        0
    } else {
        json.iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
            .nth(newlines_to_skip - 1)
            .map_or(json.len(), |(index, _)| index.saturating_add(1))
    } // End of if is_first_line.
} // End of fn line_start_offset.

/// Builds a record from one `extensions.settings` entry.
fn chromium_record(id: &str, entry: &Value) -> ExtensionRecord {
    let manifest: Option<&Value> = entry.get("manifest");

    ExtensionRecord {
        id: id.to_owned(),
        name: text_at(manifest, "name"),
        version: text_at(manifest, "version"),
        enabled: chromium_enabled(entry),
        from_store: entry.get("from_webstore").and_then(Value::as_bool),
        location: entry.get("location").and_then(scalar_text),
        path: text_at(Some(entry), "path"),
    }
} // End of fn chromium_record.

/// The enabled state from `state`, else `disable_reasons`, else unknown.
fn chromium_enabled(entry: &Value) -> Option<bool> {
    let state: Option<u64> = entry.get("state").and_then(Value::as_u64);
    let reasons: Option<&Value> = entry.get("disable_reasons");

    match (state, reasons) {
        (Some(state), _) => Some(state == CHROMIUM_STATE_ENABLED),
        (None, Some(Value::Number(number))) => number.as_u64().map(|bits| bits == 0),
        (None, Some(Value::Array(list))) => Some(list.is_empty()),
        _ => None,
    } // End of match state.
} // End of fn chromium_enabled.

/// Builds a record from one `addons` entry; `None` without a string `id`.
fn firefox_record(addon: &Value) -> Option<ExtensionRecord> {
    let id: &str = addon.get("id").and_then(Value::as_str)?;
    let record = ExtensionRecord {
        id: id.to_owned(),
        name: text_at(addon.get("defaultLocale"), "name"),
        version: text_at(Some(addon), "version"),
        enabled: addon.get("active").and_then(Value::as_bool),
        from_store: None,
        location: addon.get("location").and_then(scalar_text),
        path: text_at(Some(addon), "path"),
    };

    Some(record)
} // End of fn firefox_record.

/// The string field `key` of `object`, when both exist and the field is a string.
fn text_at(object: Option<&Value>, key: &str) -> Option<String> {
    object
        .and_then(|object| object.get(key))
        .and_then(Value::as_str)
        .map(str::to_owned)
} // End of fn text_at.

/// A string or number as text (Chromium stores `location` as a number code).
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    } // End of match value.
} // End of fn scalar_text.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_fields_of_the_wrong_type_are_absent() {
        let json: &[u8] = br#"{"extensions":{"settings":{
            "abc":{"manifest":{"name":7,"version":"1.0"},"state":"on","location":"x"},
            "def":"not an object"}}}"#;
        let records: Vec<ExtensionRecord> = chromium_extensions(json).unwrap();

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].id, "abc");
        assert_eq!(records[0].name, None);
        assert_eq!(records[0].version.as_deref(), Some("1.0"));
        assert_eq!(records[0].enabled, None);
        assert_eq!(records[0].location.as_deref(), Some("x"));
        assert_eq!(
            records[1],
            ExtensionRecord {
                id: "def".to_owned(),
                ..ExtensionRecord::default()
            }
        );
    } // End of fn chromium_fields_of_the_wrong_type_are_absent.

    #[test]
    fn a_missing_list_is_empty_and_a_non_object_root_is_invalid() {
        assert!(chromium_extensions(b"{}").unwrap().is_empty());
        assert!(firefox_extensions(br#"{"addons":{}}"#).unwrap().is_empty());
        assert_eq!(
            chromium_extensions(b"[1,2]"),
            Err(FormatError::Invalid {
                format: CHROMIUM_FORMAT,
                field: "root"
            })
        );
    } // End of fn a_missing_list_is_empty_and_a_non_object_root_is_invalid.

    #[test]
    fn invalid_json_reports_the_byte_offset() {
        let json: &[u8] = b"{\n  \"addons\": [,]\n}";
        let error = firefox_extensions(json).unwrap_err();
        let FormatError::Malformed { offset, .. } = error else {
            panic!("expected Malformed, got {error:?}");
        }; // End of let-else offset.

        assert_eq!(json.get(offset), Some(&b','));
        assert_eq!(
            chromium_extensions(b""),
            Err(FormatError::Malformed {
                format: CHROMIUM_FORMAT,
                offset: 0
            })
        );
    } // End of fn invalid_json_reports_the_byte_offset.

    #[test]
    fn oversized_documents_are_refused_before_parsing() {
        let big: Vec<u8> = vec![b' '; MAX_JSON_BYTES + 1];

        assert_eq!(
            firefox_extensions(&big),
            Err(FormatError::TooLarge {
                format: FIREFOX_FORMAT,
                size: MAX_JSON_BYTES + 1,
                limit: MAX_JSON_BYTES
            })
        );
    } // End of fn oversized_documents_are_refused_before_parsing.
} // End of mod tests.
