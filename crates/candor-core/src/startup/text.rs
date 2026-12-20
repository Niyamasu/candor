//! Text helpers for startup items: stable ids built from exact UTF-16 names, and
//! environment-variable expansion for display and for locating a program to verify (never for
//! anything written back).

use std::ffi::OsStr;

use candor_os::WideText;

use super::model::StartupItemId;

/// `%`.
const PERCENT: u16 = 0x25;
/// The `\SystemRoot\` prefix of service image paths.
const SYSTEM_ROOT_PREFIX: &str = r"\SystemRoot\";
/// The environment variable that prefix stands for.
const SYSTEM_ROOT_VARIABLE: &str = "SystemRoot";

/// The id `prefix` + `:` + the exact name (the name as hex UTF-16 units when it is not valid
/// Unicode, so two different names never share an id).
#[must_use]
pub(crate) fn item_id(prefix: &str, name: &WideText) -> StartupItemId {
    let exact: String = name
        .to_string_exact()
        .unwrap_or_else(|| units_as_hex(name.units()));

    StartupItemId(format!("{prefix}:{exact}"))
} // End of fn item_id.

/// The exact text of an OS string, or its encoded bytes as hex when it is not valid Unicode.
#[must_use]
pub(crate) fn os_text_exact(text: &OsStr) -> String {
    text.to_str()
        .map_or_else(|| bytes_as_hex(text.as_encoded_bytes()), ToOwned::to_owned)
} // End of fn os_text_exact.

/// `units` as `u16:` followed by four hex digits per unit.
fn units_as_hex(units: &[u16]) -> String {
    let mut text = String::with_capacity(4 + units.len() * 4);

    text.push_str("u16:");
    for unit in units {
        text.push_str(&format!("{unit:04x}"));
    } // End of for unit.

    text
} // End of fn units_as_hex.

/// `bytes` as `bytes:` followed by two hex digits per byte.
fn bytes_as_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(6 + bytes.len() * 2);

    text.push_str("bytes:");
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    } // End of for byte.

    text
} // End of fn bytes_as_hex.

/// Expands `%NAME%` references found in `environment` (names compared case-insensitively) and
/// a leading `\SystemRoot\`. Unknown or unterminated references stay as they are, as
/// `ExpandEnvironmentStrings` leaves them.
#[must_use]
pub(crate) fn expand_environment(units: &[u16], environment: &[(WideText, WideText)]) -> Vec<u16> {
    let rooted: Vec<u16> = expand_system_root(units, environment);
    let mut expanded: Vec<u16> = Vec::with_capacity(rooted.len());
    let mut rest: &[u16] = &rooted;

    while let Some(start) = rest.iter().position(|unit| *unit == PERCENT) {
        let (before, from_percent) = rest.split_at(start);
        let after_percent: &[u16] = from_percent.get(1..).unwrap_or_default();

        expanded.extend_from_slice(before);

        let Some(length) = after_percent.iter().position(|unit| *unit == PERCENT) else {
            expanded.extend_from_slice(from_percent);
            rest = &[];
            break;
        }; // End of let-else length.

        let (name, closing) = after_percent.split_at(length);

        match lookup(name, environment) {
            Some(value) => {
                expanded.extend_from_slice(value.units());
                rest = closing.get(1..).unwrap_or_default();
            }
            None => {
                expanded.push(PERCENT);
                expanded.extend_from_slice(name);
                rest = closing;
            }
        } // End of match lookup.
    } // End of while let start.

    expanded.extend_from_slice(rest);
    expanded
} // End of fn expand_environment.

/// `units` with a leading `\SystemRoot\` replaced by `%SystemRoot%\` when the variable is
/// known; otherwise unchanged.
fn expand_system_root(units: &[u16], environment: &[(WideText, WideText)]) -> Vec<u16> {
    let prefix = WideText::from_str_units(SYSTEM_ROOT_PREFIX);
    let prefix_length: usize = prefix.units().len();
    let head: Option<&[u16]> = units.get(..prefix_length);
    let has_prefix =
        head.is_some_and(|head| WideText::from_units(head.to_vec()).eq_ignore_case(&prefix));
    let variable = WideText::from_str_units(SYSTEM_ROOT_VARIABLE);
    let root: Option<&WideText> = lookup(variable.units(), environment);

    match (has_prefix, root) {
        (true, Some(root)) => {
            let tail: &[u16] = units.get(prefix_length - 1..).unwrap_or_default();
            let mut joined: Vec<u16> = Vec::with_capacity(root.units().len() + tail.len());

            joined.extend_from_slice(root.units());
            joined.extend_from_slice(tail);
            joined
        }
        _ => units.to_vec(),
    } // End of match (has_prefix, root).
} // End of fn expand_system_root.

/// The value of variable `name` (case-insensitive), when present and the name is not empty.
fn lookup<'a>(name: &[u16], environment: &'a [(WideText, WideText)]) -> Option<&'a WideText> {
    let wanted = WideText::from_units(name.to_vec());
    let is_empty = wanted.is_empty();

    if is_empty {
        return None;
    } // End of if is_empty.

    environment
        .iter()
        .find(|(key, _)| key.eq_ignore_case(&wanted))
        .map(|(_, value)| value)
} // End of fn lookup.

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Vec<(WideText, WideText)> {
        vec![
            (
                WideText::from_str_units("ProgramFiles"),
                WideText::from_str_units(r"C:\Program Files"),
            ),
            (
                WideText::from_str_units("SYSTEMROOT"),
                WideText::from_str_units(r"C:\Windows"),
            ),
        ]
    } // End of fn env.

    fn expand(text: &str) -> String {
        let units: Vec<u16> = text.encode_utf16().collect();
        let expanded: Vec<u16> = expand_environment(&units, &env());

        String::from_utf16_lossy(&expanded)
    } // End of fn expand.

    #[test]
    fn known_variables_expand_case_insensitively() {
        assert_eq!(
            expand(r"%programfiles%\App\app.exe"),
            r"C:\Program Files\App\app.exe"
        );
        assert_eq!(
            expand(r"%SystemRoot%\system32\svchost.exe -k x"),
            r"C:\Windows\system32\svchost.exe -k x"
        );
    } // End of fn known_variables_expand_case_insensitively.

    #[test]
    fn unknown_empty_and_unterminated_references_stay() {
        assert_eq!(expand("%NOPE%\\a"), "%NOPE%\\a");
        assert_eq!(expand("100%% sure"), "100%% sure");
        assert_eq!(
            expand("50% off %ProgramFiles%"),
            r"50% off C:\Program Files"
        );
        assert_eq!(expand("tail %open"), "tail %open");
    } // End of fn unknown_empty_and_unterminated_references_stay.

    #[test]
    fn system_root_prefix_expands() {
        assert_eq!(
            expand(r"\SystemRoot\System32\drivers\x.sys"),
            r"C:\Windows\System32\drivers\x.sys"
        );
        assert_eq!(expand(r"System32\drivers\x.sys"), r"System32\drivers\x.sys");
    } // End of fn system_root_prefix_expands.

    #[test]
    fn ids_are_exact_and_distinct_for_invalid_unicode() {
        let plain: StartupItemId = item_id("run", &WideText::from_str_units("OneDrive"));
        let lone_a: StartupItemId = item_id("run", &WideText::from_units(vec![0xD800]));
        let lone_b: StartupItemId = item_id("run", &WideText::from_units(vec![0xD801]));

        assert_eq!(plain.0, "run:OneDrive");
        assert_eq!(lone_a.0, "run:u16:d800");
        assert_ne!(lone_a, lone_b);
    } // End of fn ids_are_exact_and_distinct_for_invalid_unicode.
} // End of mod tests.
