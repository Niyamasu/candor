//! Case-insensitive path comparison for exclusions and the protected-path policy.
//!
//! Windows compares names case-insensitively, so both sides are reduced to lowercase
//! components with the verbatim (`\\?\`, `\\?\UNC\`) and device (`\\.\`) prefixes folded into
//! their plain forms. The reduction also applies what the Win32 layer does to a name: `.` is
//! dropped, `..` removes the previous component, trailing dots and spaces are trimmed and a
//! stream suffix (`name::$DATA`) is cut. An administrative share (`\\host\c$`) folds to its
//! drive (`c:`), so `\\localhost\C$\Windows` and `C:\Windows` compare equal.
//!
//! A non-Unicode name compares by its lossy form; the only effect of a lossy collision, like
//! the share folding for a remote host, is an extra match, which for exclusions and protection
//! is the safe direction. Paths themselves are never rebuilt from this form.

use std::path::{Component, Path, Prefix};

/// A path reduced for comparison: a lowercase prefix key and lowercase normal components.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ComparablePath {
    /// The drive or share, for example `d:` or `\\host\share`; empty for relative paths.
    prefix: String,
    /// The normal components after the root, lowercase, with `.` and `..` applied.
    parts: Vec<String>,
    /// True for device-namespace (`\\.\X`) and verbatim non-disk, non-UNC prefixes (for
    /// example `\\?\Volume{...}` or `\\?\GLOBALROOT`), which no policy can place.
    is_device: bool,
} // End of struct ComparablePath.

impl ComparablePath {
    /// Reduces `path` for comparison.
    #[must_use]
    pub fn new(path: &Path) -> Self {
        let mut prefix = String::new();
        let mut parts: Vec<String> = Vec::new();
        let mut is_device = false;

        for component in path.components() {
            match component {
                Component::Prefix(found) => {
                    is_device = is_device_prefix(found.kind());
                    prefix = prefix_key(found.kind());
                }
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    parts.pop();
                }
                Component::Normal(name) => push_name(&mut parts, &name.to_string_lossy()),
            } // End of match component.
        } // End of for component.

        Self {
            prefix,
            parts,
            is_device,
        }
    } // End of fn new.

    /// True for device-namespace and verbatim volume paths, which every guard refuses.
    #[must_use]
    pub fn is_device(&self) -> bool {
        self.is_device
    } // End of fn is_device.

    /// True when the path has no drive or share prefix.
    #[must_use]
    pub fn is_relative(&self) -> bool {
        self.prefix.is_empty()
    } // End of fn is_relative.

    /// True when `self` equals `ancestor` or lies below it.
    #[must_use]
    pub fn is_within(&self, ancestor: &Self) -> bool {
        let same_prefix = self.prefix == ancestor.prefix;

        same_prefix && self.parts.starts_with(&ancestor.parts)
    } // End of fn is_within.

    /// True when both paths name the same drive or share (a lexical proxy for "same volume";
    /// a folder mounted into another volume is not seen).
    #[must_use]
    pub fn same_volume(&self, other: &Self) -> bool {
        let has_prefix = !self.prefix.is_empty();

        has_prefix && self.prefix == other.prefix
    } // End of fn same_volume.

    /// True when the path is a volume or share root (no components after the root).
    #[must_use]
    pub fn is_volume_root(&self) -> bool {
        let has_prefix = !self.prefix.is_empty();

        has_prefix && self.parts.is_empty()
    } // End of fn is_volume_root.

    /// The path one level up, or `None` at a volume root or an empty relative path.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let (_, parent_parts) = self.parts.split_last()?;

        Some(Self {
            prefix: self.prefix.clone(),
            parts: parent_parts.to_vec(),
            is_device: self.is_device,
        })
    } // End of fn parent.

    /// The lowercase components after the root.
    #[must_use]
    pub fn parts(&self) -> &[String] {
        &self.parts
    } // End of fn parts.
} // End of impl ComparablePath.

/// Adds one name the way Win32 reads it: stream suffix cut, trailing dots and spaces trimmed,
/// lowercase; a name that trims to nothing (`...`) is dropped like `.`.
fn push_name(parts: &mut Vec<String>, name: &str) {
    let without_stream: &str = name.split(':').next().unwrap_or(name);
    let trimmed: &str = without_stream.trim_end_matches(['.', ' ']);
    let is_empty = trimmed.is_empty();

    if !is_empty {
        parts.push(trimmed.to_lowercase());
    } // End of if not is_empty.
} // End of fn push_name.

/// True for prefixes that name a device or a volume by GUID rather than a drive or share.
fn is_device_prefix(prefix: Prefix<'_>) -> bool {
    matches!(prefix, Prefix::DeviceNS(_) | Prefix::Verbatim(_))
} // End of fn is_device_prefix.

/// The comparison key of a path prefix; verbatim, device and plain forms of one drive give one
/// key, and an administrative share gives its drive's key.
fn prefix_key(prefix: Prefix<'_>) -> String {
    match prefix {
        Prefix::Verbatim(name) | Prefix::DeviceNS(name) => {
            device_key(&name.to_string_lossy().to_lowercase())
        }
        Prefix::VerbatimUNC(host, share) | Prefix::UNC(host, share) => {
            let share_text: String = share.to_string_lossy().to_lowercase();

            admin_share_drive(&share_text).unwrap_or_else(|| {
                format!(r"\\{}\{share_text}", host.to_string_lossy().to_lowercase())
            })
        }
        Prefix::VerbatimDisk(letter) | Prefix::Disk(letter) => {
            format!("{}:", char::from(letter).to_ascii_lowercase())
        }
    } // End of match prefix.
} // End of fn prefix_key.

/// The key of a device or verbatim name: `c:` stays a drive key (still flagged as a device),
/// anything else keeps a device marker.
fn device_key(name: &str) -> String {
    let is_drive = is_drive_text(name);

    if is_drive {
        name.to_owned()
    } else {
        format!(r"\\.\{name}")
    } // End of if is_drive.
} // End of fn device_key.

/// The drive key of an administrative share name (`c$` gives `c:`).
fn admin_share_drive(share: &str) -> Option<String> {
    let letter_text: &str = share.strip_suffix('$')?;
    let mut letters = letter_text.chars();
    let letter: char = letters.next()?;
    let is_single_letter = letters.next().is_none() && letter.is_ascii_alphabetic();

    is_single_letter.then(|| format!("{letter}:"))
} // End of fn admin_share_drive.

/// True for `x:` (one ASCII letter and a colon).
fn is_drive_text(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();

    matches!(bytes, [letter, b':'] if letter.is_ascii_alphabetic())
} // End of fn is_drive_text.

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn reduce(text: &str) -> ComparablePath {
        ComparablePath::new(Path::new(text))
    } // End of fn reduce.

    #[test]
    fn verbatim_and_plain_forms_compare_equal() {
        assert_eq!(reduce(r"D:\Data\X"), reduce(r"\\?\d:\data\x"));
        assert!(reduce(r"\\?\UNC\Host\C$\a").is_within(&reduce(r"c:\")));
        assert!(reduce(r"\\host\share\a").is_within(&reduce(r"\\HOST\Share")));
    } // End of fn verbatim_and_plain_forms_compare_equal.

    #[test]
    fn win32_name_rules_are_applied() {
        assert_eq!(reduce(r"C:\Windows.\"), reduce(r"C:\windows"));
        assert_eq!(reduce(r"C:\Windows ..\x"), reduce(r"C:\windows\x"));
        assert_eq!(
            reduce(r"C:\Windows::$INDEX_ALLOCATION"),
            reduce(r"C:\Windows")
        );
        assert_eq!(reduce(r"C:\Users\me\..\..\Windows"), reduce(r"C:\Windows"));
        assert_eq!(reduce(r"C:\Users\.\me\"), reduce(r"c:\users\me"));
    } // End of fn win32_name_rules_are_applied.

    #[test]
    fn device_forms_are_flagged_but_keep_their_drive() {
        let device = reduce(r"\\.\C:\Windows");
        let guid = reduce(r"\\?\Volume{0000}\Windows");

        assert!(device.is_device());
        assert!(device.is_within(&reduce(r"C:\Windows")));
        assert!(guid.is_device());
        assert!(!guid.is_within(&reduce(r"C:\")));
        assert!(!reduce(r"C:\x").is_device());
    } // End of fn device_forms_are_flagged_but_keep_their_drive.

    #[test]
    fn same_volume_compares_prefixes_only() {
        assert!(reduce(r"D:\a").same_volume(&reduce(r"\\?\d:\b\c")));
        assert!(!reduce(r"D:\a").same_volume(&reduce(r"E:\a")));
        assert!(!reduce(r"a\b").same_volume(&reduce(r"a\b")));
    } // End of fn same_volume_compares_prefixes_only.
} // End of mod tests.
