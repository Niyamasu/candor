//! Lossless serde for OS paths.
//!
//! A path that is valid Unicode serializes as a JSON string; any other path (an unpaired UTF-16
//! surrogate on Windows, non-UTF-8 bytes elsewhere) serializes as `{"units": [...]}` with its
//! UTF-16 units (Windows) or bytes (other systems). Both forms read back to the same `PathBuf`,
//! so a plan hash or a manifest never depends on a lossy conversion.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The two serialized forms.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum WireForm {
    /// Valid Unicode.
    Text(String),
    /// Raw units: UTF-16 on Windows, bytes elsewhere.
    Units {
        /// The units.
        units: Vec<RawUnit>,
    },
} // End of enum WireForm.

/// One raw unit of an OS string.
#[cfg(windows)]
type RawUnit = u16;

/// One raw unit of an OS string.
#[cfg(not(windows))]
type RawUnit = u8;

/// Serializes `path` losslessly.
///
/// # Errors
///
/// Whatever the serializer returns.
pub fn serialize<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    let form: WireForm = match path.to_str() {
        Some(text) => WireForm::Text(text.to_owned()),
        None => WireForm::Units {
            units: raw_units(path),
        },
    }; // End of match to_str.

    form.serialize(serializer)
} // End of fn serialize.

/// Reads a path written by [`serialize`].
///
/// # Errors
///
/// Whatever the deserializer returns, or a custom error for bytes that are not an OS string.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PathBuf, D::Error> {
    let form: WireForm = WireForm::deserialize(deserializer)?;

    match form {
        WireForm::Text(text) => Ok(PathBuf::from(text)),
        WireForm::Units { units } => Ok(PathBuf::from(from_raw_units(&units))),
    } // End of match form.
} // End of fn deserialize.

/// The raw units of `path`.
#[cfg(windows)]
fn raw_units(path: &Path) -> Vec<RawUnit> {
    use std::os::windows::ffi::OsStrExt;

    path.as_os_str().encode_wide().collect()
} // End of fn raw_units.

/// The raw units of `path`.
#[cfg(not(windows))]
fn raw_units(path: &Path) -> Vec<RawUnit> {
    use std::os::unix::ffi::OsStrExt;

    path.as_os_str().as_bytes().to_vec()
} // End of fn raw_units.

/// Rebuilds an OS string from raw units.
#[cfg(windows)]
fn from_raw_units(units: &[RawUnit]) -> OsString {
    use std::os::windows::ffi::OsStringExt;

    OsString::from_wide(units)
} // End of fn from_raw_units.

/// Rebuilds an OS string from raw units.
#[cfg(not(windows))]
fn from_raw_units(units: &[RawUnit]) -> OsString {
    use std::os::unix::ffi::OsStringExt;

    OsString::from_vec(units.to_vec())
} // End of fn from_raw_units.

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Holder {
        #[serde(with = "super")]
        path: PathBuf,
    }

    #[test]
    fn unicode_path_is_a_plain_string() {
        let holder = Holder {
            path: PathBuf::from(r"D:\a\b.txt"),
        };
        let text: String = serde_json::to_string(&holder).unwrap();

        assert_eq!(text, r#"{"path":"D:\\a\\b.txt"}"#);
        assert_eq!(serde_json::from_str::<Holder>(&text).unwrap(), holder);
    } // End of fn unicode_path_is_a_plain_string.

    #[cfg(windows)]
    #[test]
    fn unpaired_surrogate_round_trips() {
        use std::os::windows::ffi::OsStringExt;

        let units: [u16; 3] = [0x0061, 0xD800, 0x0062];
        let holder = Holder {
            path: PathBuf::from(OsString::from_wide(&units)),
        };
        let text: String = serde_json::to_string(&holder).unwrap();

        assert!(text.contains("units"));
        assert_eq!(serde_json::from_str::<Holder>(&text).unwrap(), holder);
    } // End of fn unpaired_surrogate_round_trips.
} // End of mod tests.
