//! UTF-16 conversions and long-path syntax for Win32 calls.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Components, Path, Prefix};

/// The long-path prefix for local paths.
const VERBATIM_PREFIX: &str = r"\\?\";

/// The long-path prefix for UNC paths (replaces the leading `\\`).
const VERBATIM_UNC_PREFIX: &str = r"\\?\UNC\";

/// The UTF-16 path separator.
const BACKSLASH: u16 = 0x5C;

/// Encodes `text` as UTF-16 with a terminating NUL, for `PCWSTR` parameters.
#[must_use]
pub fn to_wide_nul(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
} // End of fn to_wide_nul.

/// Decodes UTF-16 up to the first NUL (or the whole buffer when there is none).
#[must_use]
pub fn from_wide_nul(buffer: &[u16]) -> OsString {
    let end: usize = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    let content: &[u16] = buffer.get(..end).unwrap_or(buffer);

    OsString::from_wide(content)
} // End of fn from_wide_nul.

/// Returns `path` in verbatim long-path form (`\\?\C:\...` or `\\?\UNC\server\share\...`),
/// NUL-terminated, so paths over 260 characters work without the process-wide opt-in.
///
/// The path is built in UTF-16 units straight from its components, so names holding unpaired
/// surrogates (legal on NTFS) survive unchanged. The verbatim form disables normalization, so
/// `.` segments are dropped and `..` segments remove the previous name here, lexically (never
/// through `GetFullPathNameW`, which would also strip trailing dots and spaces that are part of
/// real names). Paths that already start with `\\?\` or `\\.\`, and relative paths, are
/// passed through unchanged.
#[must_use]
pub fn to_verbatim_wide(path: &Path) -> Vec<u16> {
    verbatim_units(path).unwrap_or_else(|| to_wide_nul(path.as_os_str()))
} // End of fn to_verbatim_wide.

/// The verbatim form of an absolute drive or UNC path; `None` for every other kind of path.
fn verbatim_units(path: &Path) -> Option<Vec<u16>> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return None;
    }; // End of let-else prefix.
    let is_relative = !path.is_absolute();

    if is_relative {
        return None;
    } // End of if is_relative.

    let mut units: Vec<u16> = prefix_units(prefix.kind())?;
    let names: Vec<&OsStr> = normalized_names(components);
    let is_root_only = names.is_empty();

    for name in names {
        units.push(BACKSLASH);
        units.extend(name.encode_wide());
    } // End of for name.

    if is_root_only {
        units.push(BACKSLASH);
    } // End of if is_root_only.

    units.push(0);
    Some(units)
} // End of fn verbatim_units.

/// The verbatim prefix units of a drive or UNC prefix; `None` for verbatim and device prefixes,
/// which are passed through as given.
fn prefix_units(kind: Prefix<'_>) -> Option<Vec<u16>> {
    match kind {
        Prefix::Disk(letter) => {
            let mut units: Vec<u16> = VERBATIM_PREFIX.encode_utf16().collect();

            units.extend([u16::from(letter), u16::from(b':')]);
            Some(units)
        }
        Prefix::UNC(server, share) => {
            let mut units: Vec<u16> = VERBATIM_UNC_PREFIX.encode_utf16().collect();

            units.extend(server.encode_wide());
            units.push(BACKSLASH);
            units.extend(share.encode_wide());
            Some(units)
        }
        Prefix::Verbatim(_)
        | Prefix::VerbatimUNC(_, _)
        | Prefix::VerbatimDisk(_)
        | Prefix::DeviceNS(_) => None,
    } // End of match kind.
} // End of fn prefix_units.

/// The path's names after the prefix, with `.` dropped and `..` removing the previous name
/// (never climbing above the root, as Windows does).
fn normalized_names(components: Components<'_>) -> Vec<&OsStr> {
    let mut names: Vec<&OsStr> = Vec::new();

    for component in components {
        match component {
            Component::Normal(name) => names.push(name),
            Component::ParentDir => {
                names.pop();
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        } // End of match component.
    } // End of for component.

    names
} // End of fn normalized_names.

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(wide: &[u16]) -> String {
        from_wide_nul(wide).to_string_lossy().into_owned()
    } // End of fn decode.

    #[test]
    fn local_paths_get_the_verbatim_prefix() {
        let wide = to_verbatim_wide(Path::new("D:/data/file.txt"));

        assert_eq!(decode(&wide), r"\\?\D:\data\file.txt");
        assert_eq!(wide.last(), Some(&0));
    } // End of fn local_paths_get_the_verbatim_prefix.

    #[test]
    fn unc_paths_get_the_unc_prefix() {
        let wide = to_verbatim_wide(Path::new(r"\\server\share\x"));

        assert_eq!(decode(&wide), r"\\?\UNC\server\share\x");
    } // End of fn unc_paths_get_the_unc_prefix.

    #[test]
    fn verbatim_and_relative_paths_pass_through() {
        assert_eq!(
            decode(&to_verbatim_wide(Path::new(r"\\?\D:\x"))),
            r"\\?\D:\x"
        );
        assert_eq!(decode(&to_verbatim_wide(Path::new("relative"))), "relative");
    } // End of fn verbatim_and_relative_paths_pass_through.

    #[test]
    fn decoding_stops_at_the_first_nul() {
        let buffer: Vec<u16> = vec![0x41, 0x42, 0, 0x43];

        assert_eq!(decode(&buffer), "AB");
        assert_eq!(decode(&[0x41]), "A");
    } // End of fn decoding_stops_at_the_first_nul.

    #[test]
    fn dot_segments_are_resolved_before_the_prefix_is_added() {
        let wide = to_verbatim_wide(Path::new(r"D:\x\.\y\..\z"));

        assert_eq!(decode(&wide), r"\\?\D:\x\z");
        assert_eq!(decode(&to_verbatim_wide(Path::new(r"D:\"))), r"\\?\D:\");
        assert_eq!(
            decode(&to_verbatim_wide(Path::new(r"D:\..\a"))),
            r"\\?\D:\a"
        );
    } // End of fn dot_segments_are_resolved_before_the_prefix_is_added.

    #[test]
    fn unpaired_surrogates_survive_unchanged() {
        let units: Vec<u16> = r"D:\a".encode_utf16().chain([0xD800, 0x62]).collect();
        let path = std::path::PathBuf::from(OsString::from_wide(&units));
        let wide = to_verbatim_wide(&path);
        let expected: Vec<u16> = r"\\?\D:\a"
            .encode_utf16()
            .chain([0xD800, 0x62, 0])
            .collect();

        assert_eq!(wide, expected);
    } // End of fn unpaired_surrogates_survive_unchanged.
} // End of mod tests.
