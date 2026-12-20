//! Parser for Windows shortcut (`.lnk`) files, following the MS-SHLLINK structure.
//!
//! It reads only the fields needed to find a shortcut's target path, checks every length and
//! offset against the input before use, and never resolves the link through the shell, so
//! reading a shortcut can never search, rewrite the link or show a dialog.
//!
//! Read in order: the 76-byte `ShellLinkHeader`, the optional `LinkTargetIDList` (skipped by
//! its size), the optional `LinkInfo` (local base path, network share, common path suffix) and
//! the `StringData` fields up to the working directory. Extra data blocks (for example
//! environment-variable paths) are not read in Phase 1; a link that only has those or only a
//! shell item id list reports no target.

mod bytes;
mod link_info;

pub use bytes::DecodedText;

use bytes::{TextEncoding, counted, read_u16, read_u32, slice};
use link_info::LinkInfo;

/// The largest input [`parse`] accepts; real shortcuts are a few kilobytes.
pub const MAX_LNK_BYTES: usize = 1024 * 1024;

/// The fixed size of `ShellLinkHeader`.
const HEADER_SIZE: usize = 0x4C;
/// The `LinkCLSID` every shortcut carries: 00021401-0000-0000-C000-000000000046.
const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
/// Structure name used in header errors.
const HEADER: &str = "shell link header";

/// Why a shortcut could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LnkError {
    /// The input is larger than [`MAX_LNK_BYTES`].
    #[error("shortcut is {length} bytes, above the {MAX_LNK_BYTES}-byte limit")]
    TooLarge {
        /// The input length.
        length: usize,
    },
    /// The header size or class id is not the shortcut one.
    #[error("not a shortcut file: bad {field}")]
    NotAShortcut {
        /// The header field that did not match.
        field: &'static str,
    },
    /// A field points or extends past the end of its structure.
    #[error("{structure} extends past the input: {length} bytes at offset {offset}")]
    OutOfBounds {
        /// The structure being read.
        structure: &'static str,
        /// The offset of the read.
        offset: usize,
        /// The bytes the read needed.
        length: usize,
    },
    /// A size or offset has a value the specification does not allow.
    #[error("{structure} has an invalid size or offset {value}")]
    BadValue {
        /// The structure being read.
        structure: &'static str,
        /// The value found.
        value: u32,
    },
    /// A NUL-terminated string has no terminator inside its structure.
    #[error("{structure} string has no terminator")]
    Unterminated {
        /// The structure being read.
        structure: &'static str,
    },
} // End of enum LnkError.

/// The `LinkFlags` bits this parser reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LinkFlags(pub u32);

impl LinkFlags {
    /// A `LinkTargetIDList` follows the header.
    pub const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
    /// A `LinkInfo` structure is present.
    pub const HAS_LINK_INFO: u32 = 0x0000_0002;
    /// `StringData` has a description.
    pub const HAS_NAME: u32 = 0x0000_0004;
    /// `StringData` has a relative path.
    pub const HAS_RELATIVE_PATH: u32 = 0x0000_0008;
    /// `StringData` has a working directory.
    pub const HAS_WORKING_DIR: u32 = 0x0000_0010;
    /// `StringData` is UTF-16 instead of the system code page.
    pub const IS_UNICODE: u32 = 0x0000_0080;
    /// `LinkInfo` is present but must be ignored.
    pub const FORCE_NO_LINK_INFO: u32 = 0x0000_0100;

    /// True when every bit of `flag` is set.
    #[must_use]
    pub fn contains(self, flag: u32) -> bool {
        self.0 & flag == flag
    } // End of fn contains.
} // End of impl LinkFlags.

/// Where a shortcut's target path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TargetKind {
    /// A local path (`LinkInfo` local base path plus suffix).
    Local,
    /// A network path (`\\server\share` plus suffix).
    Network,
    /// A path relative to the shortcut's own folder (`StringData` relative path).
    Relative,
} // End of enum TargetKind.

/// The target path of a shortcut.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkTarget {
    /// Where the path came from.
    pub kind: TargetKind,
    /// The path text.
    pub path: String,
    /// False when part of the path could not be decoded exactly (see [`DecodedText::exact`]);
    /// a missing inexact path proves nothing.
    pub exact: bool,
} // End of struct LinkTarget.

/// The fields of a shortcut needed to find its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellLink {
    flags: LinkFlags,
    target_attributes: u32,
    target_size: u32,
    link_info: LinkInfo,
    relative_path: Option<DecodedText>,
    working_dir: Option<DecodedText>,
} // End of struct ShellLink.

impl ShellLink {
    /// The header's `LinkFlags`.
    #[must_use]
    pub fn flags(&self) -> LinkFlags {
        self.flags
    } // End of fn flags.

    /// The target's attribute bits as recorded when the link was saved.
    #[must_use]
    pub fn target_attributes(&self) -> u32 {
        self.target_attributes
    } // End of fn target_attributes.

    /// The low 32 bits of the target's size as recorded when the link was saved.
    #[must_use]
    pub fn target_size(&self) -> u32 {
        self.target_size
    } // End of fn target_size.

    /// The local base path from `LinkInfo`.
    #[must_use]
    pub fn local_base_path(&self) -> Option<&DecodedText> {
        self.link_info.local_base_path.as_ref()
    } // End of fn local_base_path.

    /// The network share name from `LinkInfo`.
    #[must_use]
    pub fn net_name(&self) -> Option<&DecodedText> {
        self.link_info.net_name.as_ref()
    } // End of fn net_name.

    /// The common path suffix from `LinkInfo`.
    #[must_use]
    pub fn common_path_suffix(&self) -> Option<&DecodedText> {
        self.link_info.common_path_suffix.as_ref()
    } // End of fn common_path_suffix.

    /// The relative path from `StringData`.
    #[must_use]
    pub fn relative_path(&self) -> Option<&DecodedText> {
        self.relative_path.as_ref()
    } // End of fn relative_path.

    /// The working directory from `StringData`.
    #[must_use]
    pub fn working_dir(&self) -> Option<&DecodedText> {
        self.working_dir.as_ref()
    } // End of fn working_dir.

    /// The target path: the local path, else the network path, else the relative path.
    #[must_use]
    pub fn target(&self) -> Option<LinkTarget> {
        self.local_target()
            .or_else(|| self.network_target())
            .or_else(|| self.relative_target())
    } // End of fn target.

    /// Local base path joined with the common path suffix.
    fn local_target(&self) -> Option<LinkTarget> {
        let base: &DecodedText = self.link_info.local_base_path.as_ref()?;
        let suffix: Option<&DecodedText> = self.link_info.common_path_suffix.as_ref();

        Some(join_target(TargetKind::Local, base, suffix))
    } // End of fn local_target.

    /// Share name joined with the common path suffix.
    fn network_target(&self) -> Option<LinkTarget> {
        let share: &DecodedText = self.link_info.net_name.as_ref()?;
        let suffix: Option<&DecodedText> = self.link_info.common_path_suffix.as_ref();

        Some(join_target(TargetKind::Network, share, suffix))
    } // End of fn network_target.

    /// The relative path, as stored.
    fn relative_target(&self) -> Option<LinkTarget> {
        let relative: &DecodedText = self.relative_path.as_ref()?;

        Some(LinkTarget {
            kind: TargetKind::Relative,
            path: relative.text.clone(),
            exact: relative.exact,
        })
    } // End of fn relative_target.
} // End of impl ShellLink.

/// Joins a base and an optional suffix. MS-SHLLINK 2.3 concatenates a local base path and
/// its suffix as they are; a share name and its suffix get one backslash between them.
fn join_target(kind: TargetKind, base: &DecodedText, suffix: Option<&DecodedText>) -> LinkTarget {
    let mut path: String = base.text.clone();
    let suffix_text: &str = suffix.map_or("", |text| text.text.as_str());
    let is_network = kind == TargetKind::Network;
    let needs_separator = is_network
        && !suffix_text.is_empty()
        && !path.ends_with('\\')
        && !suffix_text.starts_with('\\');

    if needs_separator {
        path.push('\\');
    } // End of if needs_separator.

    path.push_str(suffix_text);

    let exact = base.exact && suffix.is_none_or(|text| text.exact);

    LinkTarget { kind, path, exact }
} // End of fn join_target.

/// Parses a shortcut file.
///
/// # Errors
///
/// [`LnkError`] when the input is not a shortcut, is larger than [`MAX_LNK_BYTES`], or a size
/// or offset points outside the input.
pub fn parse(data: &[u8]) -> Result<ShellLink, LnkError> {
    let is_too_large = data.len() > MAX_LNK_BYTES;

    if is_too_large {
        return Err(LnkError::TooLarge { length: data.len() });
    } // End of if is_too_large.

    let header: Header = read_header(data)?;
    let after_id_list: usize = skip_id_list(data, header.flags)?;
    let (link_info, after_link_info) = read_link_info(data, after_id_list, header.flags)?;
    let strings: StringFields = read_string_data(data, after_link_info, header.flags)?;

    Ok(ShellLink {
        flags: header.flags,
        target_attributes: header.target_attributes,
        target_size: header.target_size,
        link_info,
        relative_path: strings.relative_path,
        working_dir: strings.working_dir,
    })
} // End of fn parse.

/// The header fields this parser keeps.
#[derive(Debug, Clone, Copy)]
struct Header {
    flags: LinkFlags,
    target_attributes: u32,
    target_size: u32,
} // End of struct Header.

/// Reads and checks `ShellLinkHeader`.
fn read_header(data: &[u8]) -> Result<Header, LnkError> {
    let header_size: u32 = read_u32(data, 0, HEADER)?;
    let has_header_size = usize::try_from(header_size).is_ok_and(|size| size == HEADER_SIZE);

    if !has_header_size {
        return Err(LnkError::NotAShortcut {
            field: "header size",
        });
    } // End of if not has_header_size.

    slice(data, 0, HEADER_SIZE, HEADER)?;

    let clsid: &[u8] = slice(data, 4, LINK_CLSID.len(), HEADER)?;
    let has_link_clsid = clsid == LINK_CLSID;

    if !has_link_clsid {
        return Err(LnkError::NotAShortcut { field: "class id" });
    } // End of if not has_link_clsid.

    Ok(Header {
        flags: LinkFlags(read_u32(data, 0x14, HEADER)?),
        target_attributes: read_u32(data, 0x18, HEADER)?,
        target_size: read_u32(data, 0x34, HEADER)?,
    })
} // End of fn read_header.

/// Skips the `LinkTargetIDList` when present; returns the offset after it.
fn skip_id_list(data: &[u8], flags: LinkFlags) -> Result<usize, LnkError> {
    const ID_LIST: &str = "link target id list";

    let has_id_list = flags.contains(LinkFlags::HAS_LINK_TARGET_ID_LIST);

    if !has_id_list {
        return Ok(HEADER_SIZE);
    } // End of if not has_id_list.

    let size: usize = usize::from(read_u16(data, HEADER_SIZE, ID_LIST)?);
    let list_start: usize = HEADER_SIZE.saturating_add(2);

    slice(data, list_start, size, ID_LIST)?;
    Ok(list_start.saturating_add(size))
} // End of fn skip_id_list.

/// Reads `LinkInfo` when present and not forced off; returns it and the offset after it.
fn read_link_info(
    data: &[u8],
    offset: usize,
    flags: LinkFlags,
) -> Result<(LinkInfo, usize), LnkError> {
    let has_link_info = flags.contains(LinkFlags::HAS_LINK_INFO);

    if !has_link_info {
        return Ok((LinkInfo::default(), offset));
    } // End of if not has_link_info.

    let (link_info, next) = link_info::parse(data, offset)?;
    let is_ignored = flags.contains(LinkFlags::FORCE_NO_LINK_INFO);
    let kept: LinkInfo = if is_ignored {
        LinkInfo::default()
    } else {
        link_info
    }; // End of if is_ignored.

    Ok((kept, next))
} // End of fn read_link_info.

/// The `StringData` fields this parser keeps.
#[derive(Debug, Default)]
struct StringFields {
    relative_path: Option<DecodedText>,
    working_dir: Option<DecodedText>,
} // End of struct StringFields.

/// Reads `StringData` up to the working directory (description, relative path, working dir).
fn read_string_data(
    data: &[u8],
    offset: usize,
    flags: LinkFlags,
) -> Result<StringFields, LnkError> {
    let is_unicode = flags.contains(LinkFlags::IS_UNICODE);
    let encoding: TextEncoding = if is_unicode {
        TextEncoding::Utf16
    } else {
        TextEncoding::Ansi
    }; // End of if is_unicode.
    let reader = StringReader { data, encoding };
    let (_name, after_name) = reader.read_if(offset, flags.contains(LinkFlags::HAS_NAME))?;
    let (relative_path, after_relative) =
        reader.read_if(after_name, flags.contains(LinkFlags::HAS_RELATIVE_PATH))?;
    let (working_dir, _after_working_dir) =
        reader.read_if(after_relative, flags.contains(LinkFlags::HAS_WORKING_DIR))?;

    Ok(StringFields {
        relative_path,
        working_dir,
    })
} // End of fn read_string_data.

/// Reads the counted strings of `StringData`.
#[derive(Debug, Clone, Copy)]
struct StringReader<'a> {
    data: &'a [u8],
    encoding: TextEncoding,
} // End of struct StringReader.

impl StringReader<'_> {
    /// Reads one counted string when `is_present`; returns it and the offset after it.
    fn read_if(
        self,
        offset: usize,
        is_present: bool,
    ) -> Result<(Option<DecodedText>, usize), LnkError> {
        if !is_present {
            return Ok((None, offset));
        } // End of if not is_present.

        let count: usize = usize::from(read_u16(self.data, offset, "string data")?);
        let text_start: usize = offset.saturating_add(2);
        let (text, next) = counted(self.data, text_start, count, self.encoding)?;

        Ok((Some(text), next))
    } // End of fn read_if.
} // End of impl StringReader.

#[cfg(test)]
mod tests;
