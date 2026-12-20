//! [`WideText`]: an OS string kept as its exact UTF-16 units.
//!
//! Registry values, service names, task paths and command lines are UTF-16 on Windows and may
//! hold unpaired surrogates. Converting them to `String` would replace those units, so a value
//! written back (an undo) or a command started from them would differ from what the OS holds.
//! `WideText` keeps the units; [`WideText::to_string_lossy`] is for display only.

use std::ffi::OsString;
use std::fmt;

use serde::{Deserialize, Serialize};

/// An OS string as its exact UTF-16 units (no terminating zero).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct WideText(pub Vec<u16>);

impl WideText {
    /// Wraps the given units.
    #[must_use]
    pub fn from_units(units: Vec<u16>) -> Self {
        Self(units)
    } // End of fn from_units.

    /// The UTF-16 units of `text`.
    #[must_use]
    pub fn from_str_units(text: &str) -> Self {
        let units: Vec<u16> = text.encode_utf16().collect();

        Self(units)
    } // End of fn from_str_units.

    /// The units, without a terminating zero.
    #[must_use]
    pub fn units(&self) -> &[u16] {
        &self.0
    } // End of fn units.

    /// True when there are no units.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    } // End of fn is_empty.

    /// The text for display; unpaired surrogates become U+FFFD. Never write this back.
    #[must_use]
    pub fn to_string_lossy(&self) -> String {
        String::from_utf16_lossy(&self.0)
    } // End of fn to_string_lossy.

    /// The text when it is valid UTF-16, else `None`.
    #[must_use]
    pub fn to_string_exact(&self) -> Option<String> {
        String::from_utf16(&self.0).ok()
    } // End of fn to_string_exact.

    /// The units as an `OsString`: exact on Windows; on other systems (which never hold real
    /// registry data) a lossy conversion.
    #[must_use]
    pub fn to_os_string(&self) -> OsString {
        to_os_string_impl(&self.0)
    } // End of fn to_os_string.

    /// Case-insensitive (ASCII and simple Unicode lowercase) comparison, as Windows compares
    /// registry value names and service names.
    #[must_use]
    pub fn eq_ignore_case(&self, other: &Self) -> bool {
        let left: String = self.to_string_lossy().to_lowercase();
        let right: String = other.to_string_lossy().to_lowercase();
        let is_lossless = self.to_string_exact().is_some() && other.to_string_exact().is_some();

        if is_lossless {
            left == right
        } else {
            self.0 == other.0
        } // End of if is_lossless.
    } // End of fn eq_ignore_case.
} // End of impl WideText.

/// Exact conversion on Windows.
#[cfg(windows)]
fn to_os_string_impl(units: &[u16]) -> OsString {
    use std::os::windows::ffi::OsStringExt;

    OsString::from_wide(units)
} // End of fn to_os_string_impl.

/// Lossy conversion elsewhere.
#[cfg(not(windows))]
fn to_os_string_impl(units: &[u16]) -> OsString {
    OsString::from(String::from_utf16_lossy(units))
} // End of fn to_os_string_impl.

impl fmt::Display for WideText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_string_lossy())
    } // End of fn fmt.
} // End of impl fmt::Display for WideText.

impl From<&str> for WideText {
    fn from(text: &str) -> Self {
        Self::from_str_units(text)
    } // End of fn from.
} // End of impl From<&str> for WideText.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpaired_surrogate_survives_and_is_not_exact() {
        let text = WideText::from_units(vec![0x0041, 0xD800, 0x0042]);

        assert_eq!(text.units(), &[0x0041, 0xD800, 0x0042]);
        assert!(text.to_string_exact().is_none());
        assert_eq!(text.to_string_lossy(), "A\u{FFFD}B");
    } // End of fn unpaired_surrogate_survives_and_is_not_exact.

    #[test]
    fn case_insensitive_compare_matches_registry_rules() {
        let upper = WideText::from("OneDrive");
        let lower = WideText::from("onedrive");
        let other = WideText::from("Teams");

        assert!(upper.eq_ignore_case(&lower));
        assert!(!upper.eq_ignore_case(&other));
    } // End of fn case_insensitive_compare_matches_registry_rules.
} // End of mod tests.
