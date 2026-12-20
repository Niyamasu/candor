//! UTF-16 helpers for registry strings and paths: exact units in, exact units out (no lossy
//! `String` round trip), ASCII-only case folding for comparisons.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::path::PathBuf;

use candor_os::{KnownFolders, WideText};

/// `\`.
const BACKSLASH: u16 = 0x5C;
/// `/`.
const SLASH: u16 = 0x2F;
/// `%`.
const PERCENT: u16 = 0x25;

/// The exact UTF-16 units of an OS string.
#[cfg(windows)]
pub(crate) fn os_units(text: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    text.encode_wide().collect()
} // End of fn os_units.

/// The UTF-16 units of an OS string (other systems: paths there are only test data).
#[cfg(not(windows))]
pub(crate) fn os_units(text: &OsStr) -> Vec<u16> {
    text.to_string_lossy().encode_utf16().collect()
} // End of fn os_units.

/// A path from exact UTF-16 units.
pub(crate) fn path_from_units(units: &[u16]) -> PathBuf {
    let text: OsString = WideText::from_units(units.to_vec()).to_os_string();

    PathBuf::from(text)
} // End of fn path_from_units.

/// One unit with ASCII letters lowered and `/` turned into `\`.
fn fold_unit(unit: u16) -> u16 {
    let is_upper = (0x41..=0x5A).contains(&unit);
    let is_slash = unit == SLASH;

    if is_upper {
        unit + 0x20
    } else if is_slash {
        BACKSLASH
    } else {
        unit
    } // End of if is_upper.
} // End of fn fold_unit.

/// The folded form of `units` for comparisons, with trailing separators removed.
pub(crate) fn fold_path(units: &[u16]) -> Vec<u16> {
    let mut folded: Vec<u16> = units.iter().map(|unit| fold_unit(*unit)).collect();

    while folded.last() == Some(&BACKSLASH) {
        folded.pop();
    } // End of while trailing separator.

    folded
} // End of fn fold_path.

/// True when folded `path` equals folded `prefix` or lies inside it (a separator follows).
pub(crate) fn is_within_folded(path: &[u16], prefix: &[u16]) -> bool {
    'done: {
        let is_empty_prefix = prefix.is_empty();

        if is_empty_prefix {
            break 'done false;
        } // End of if is_empty_prefix.

        let Some(rest) = path.strip_prefix(prefix) else {
            break 'done false;
        }; // End of let-else rest.

        rest.first().is_none_or(|unit| *unit == BACKSLASH)
    } // End of block 'done.
} // End of fn is_within_folded.

/// The name key used by the leftover heuristic: ASCII letters lowered, ASCII digits and every
/// non-ASCII unit kept, everything else (spaces, punctuation) dropped.
pub(crate) fn name_key(units: &[u16]) -> Vec<u16> {
    units
        .iter()
        .map(|unit| fold_unit(*unit))
        .filter(|unit| is_key_unit(*unit))
        .collect()
} // End of fn name_key.

/// True for a lowered ASCII letter, an ASCII digit or a non-ASCII unit.
fn is_key_unit(unit: u16) -> bool {
    let is_letter = (0x61..=0x7A).contains(&unit);
    let is_digit = (0x30..=0x39).contains(&unit);
    let is_non_ascii = unit > 0x7F;

    is_letter || is_digit || is_non_ascii
} // End of fn is_key_unit.

/// True when `needle` occurs in `haystack`.
pub(crate) fn contains_units(haystack: &[u16], needle: &[u16]) -> bool {
    let is_empty = needle.is_empty();

    !is_empty
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
} // End of fn contains_units.

/// Expands `%NAME%` references through `env`; `None` when a variable is unknown or a `%` is
/// unpaired.
pub(crate) fn expand_env(units: &[u16], env: &dyn KnownFolders) -> Option<Vec<u16>> {
    let mut expanded: Vec<u16> = Vec::with_capacity(units.len());
    let mut rest: &[u16] = units;

    while let Some(start) = rest.iter().position(|unit| *unit == PERCENT) {
        let (before, after_start) = rest.split_at(start);
        let after_percent: &[u16] = after_start.get(1..)?;
        let length: usize = after_percent.iter().position(|unit| *unit == PERCENT)?;
        let name_units: &[u16] = after_percent.get(..length)?;
        let name: OsString = WideText::from_units(name_units.to_vec()).to_os_string();
        let value: OsString = env.env_var(&name)?;

        expanded.extend_from_slice(before);
        expanded.extend(os_units(&value));
        rest = after_percent.get(length + 1..)?;
    } // End of while let start.

    expanded.extend_from_slice(rest);
    Some(expanded)
} // End of fn expand_env.

/// Text for an identifier: the exact string, or `u16:` and the units in hex when they are not
/// valid UTF-16.
pub(crate) fn id_text(text: &WideText) -> String {
    match text.to_string_exact() {
        Some(exact) => exact,
        None => {
            let mut hex = String::from("u16:");

            for unit in text.units() {
                // Writing to a String cannot fail.
                let _ = write!(hex, "{unit:04x}");
            } // End of for unit.

            hex
        }
    } // End of match to_string_exact.
} // End of fn id_text.

/// The last path segment of `units` (after the last `\` or `/`).
pub(crate) fn file_name_units(units: &[u16]) -> &[u16] {
    let start: usize = units
        .iter()
        .rposition(|unit| *unit == BACKSLASH || *unit == SLASH)
        .map_or(0, |index| index + 1);

    units.get(start..).unwrap_or_default()
} // End of fn file_name_units.

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    } // End of fn units.

    #[test]
    fn within_needs_a_separator_boundary() {
        let base: Vec<u16> = fold_path(&units(r"C:\Program Files\App\"));

        assert!(is_within_folded(
            &fold_path(&units(r"c:/program files/app/x.exe")),
            &base
        ));
        assert!(is_within_folded(&base, &base));
        assert!(!is_within_folded(
            &fold_path(&units(r"C:\Program Files\Apple")),
            &base
        ));
        assert!(!is_within_folded(&base, &[]));
    } // End of fn within_needs_a_separator_boundary.

    #[test]
    fn name_key_drops_punctuation_and_keeps_non_ascii() {
        assert_eq!(name_key(&units("Foo-Bar 2.0")), units("foobar20"));
        assert_eq!(name_key(&units("Évé")), units("Évé"));
    } // End of fn name_key_drops_punctuation_and_keeps_non_ascii.

    #[test]
    fn invalid_utf16_ids_use_hex() {
        let text = WideText::from_units(vec![0xD800, 0x41]);

        assert_eq!(id_text(&text), "u16:d8000041");
        assert_eq!(id_text(&WideText::from_str_units("App")), "App");
    } // End of fn invalid_utf16_ids_use_hex.

    #[test]
    fn file_name_is_the_last_segment() {
        assert_eq!(
            file_name_units(&units(r"C:\a\b.exe")),
            units("b.exe").as_slice()
        );
        assert_eq!(file_name_units(&units("b.exe")), units("b.exe").as_slice());
    } // End of fn file_name_is_the_last_segment.
} // End of mod tests.
