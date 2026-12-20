//! The `LinkInfo` structure (MS-SHLLINK 2.3): where the target lives, as a local base path
//! or a network share, plus a common path suffix.

use super::LnkError;
use super::bytes::{DecodedText, ansi_z, read_u32, slice, to_index, utf16_z};

/// The smallest valid `LinkInfoHeaderSize`.
const MIN_HEADER_SIZE: usize = 0x1C;
/// `LinkInfoHeaderSize` from which the Unicode offsets are present.
const UNICODE_HEADER_SIZE: usize = 0x24;
/// `LinkInfoFlags`: a volume id and a local base path are present.
const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x1;
/// `LinkInfoFlags`: a common network relative link and path suffix are present.
const COMMON_NETWORK_RELATIVE_LINK: u32 = 0x2;
/// The smallest valid `CommonNetworkRelativeSize`.
const MIN_NETWORK_SIZE: usize = 0x14;

/// Structure names used in errors.
const LINK_INFO: &str = "link info";
const NETWORK_LINK: &str = "common network relative link";

/// The target location fields read from `LinkInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LinkInfo {
    /// The local path prefix of the target.
    pub(crate) local_base_path: Option<DecodedText>,
    /// The network share name (`\\server\share`).
    pub(crate) net_name: Option<DecodedText>,
    /// The part of the path after the base path or share.
    pub(crate) common_path_suffix: Option<DecodedText>,
} // End of struct LinkInfo.

/// The offsets the `LinkInfo` header holds, relative to the structure start.
#[derive(Debug, Clone, Copy)]
struct LinkInfoHeader {
    header_size: usize,
    flags: u32,
    local_base_path: usize,
    network_link: usize,
    suffix: usize,
    local_base_path_unicode: usize,
    suffix_unicode: usize,
} // End of struct LinkInfoHeader.

/// Parses the `LinkInfo` at `offset`; returns it and the offset just past it.
pub(crate) fn parse(data: &[u8], offset: usize) -> Result<(LinkInfo, usize), LnkError> {
    let size: usize = to_index(read_u32(data, offset, LINK_INFO)?, LINK_INFO)?;
    let is_too_small = size < MIN_HEADER_SIZE;

    if is_too_small {
        return Err(bad_value(LINK_INFO, size));
    } // End of if is_too_small.

    let info: &[u8] = slice(data, offset, size, LINK_INFO)?;
    let header: LinkInfoHeader = read_header(info)?;
    let local_base_path: Option<DecodedText> = read_local_base_path(info, &header)?;
    let net_name: Option<DecodedText> = read_net_name(info, &header)?;
    let common_path_suffix: Option<DecodedText> = read_suffix(info, &header)?;
    let next: usize = offset.saturating_add(size);
    let link_info = LinkInfo {
        local_base_path,
        net_name,
        common_path_suffix,
    };

    Ok((link_info, next))
} // End of fn parse.

/// Reads and checks the `LinkInfo` header.
fn read_header(info: &[u8]) -> Result<LinkInfoHeader, LnkError> {
    let header_size: usize = to_index(read_u32(info, 4, LINK_INFO)?, LINK_INFO)?;
    let is_known_size = header_size == MIN_HEADER_SIZE || header_size >= UNICODE_HEADER_SIZE;
    let fits = header_size <= info.len();
    let is_valid = is_known_size && fits;

    if !is_valid {
        return Err(bad_value(LINK_INFO, header_size));
    } // End of if not is_valid.

    let has_unicode = header_size >= UNICODE_HEADER_SIZE;
    let local_base_path_unicode: usize = optional_offset(info, 0x1C, has_unicode)?;
    let suffix_unicode: usize = optional_offset(info, 0x20, has_unicode)?;

    Ok(LinkInfoHeader {
        header_size,
        flags: read_u32(info, 8, LINK_INFO)?,
        local_base_path: offset_at(info, 0x10)?,
        network_link: offset_at(info, 0x14)?,
        suffix: offset_at(info, 0x18)?,
        local_base_path_unicode,
        suffix_unicode,
    })
} // End of fn read_header.

/// Reads an offset field of the `LinkInfo` header.
fn offset_at(info: &[u8], field: usize) -> Result<usize, LnkError> {
    to_index(read_u32(info, field, LINK_INFO)?, LINK_INFO)
} // End of fn offset_at.

/// Reads an offset that exists only in the longer header; 0 when absent.
fn optional_offset(info: &[u8], field: usize, is_present: bool) -> Result<usize, LnkError> {
    if is_present {
        offset_at(info, field)
    } else {
        Ok(0)
    } // End of if is_present.
} // End of fn optional_offset.

/// Reads the local base path, preferring its Unicode form.
fn read_local_base_path(
    info: &[u8],
    header: &LinkInfoHeader,
) -> Result<Option<DecodedText>, LnkError> {
    let has_local = header.flags & VOLUME_ID_AND_LOCAL_BASE_PATH != 0;

    if !has_local {
        return Ok(None);
    } // End of if not has_local.

    let offsets = TextOffsets {
        ansi: header.local_base_path,
        unicode: header.local_base_path_unicode,
        header_size: header.header_size,
    };

    read_text(info, offsets, "local base path")
} // End of fn read_local_base_path.

/// Reads the common path suffix, preferring its Unicode form.
fn read_suffix(info: &[u8], header: &LinkInfoHeader) -> Result<Option<DecodedText>, LnkError> {
    let offsets = TextOffsets {
        ansi: header.suffix,
        unicode: header.suffix_unicode,
        header_size: header.header_size,
    };

    read_text(info, offsets, "common path suffix")
} // End of fn read_suffix.

/// The ANSI and Unicode offsets of one text field.
#[derive(Debug, Clone, Copy)]
struct TextOffsets {
    ansi: usize,
    unicode: usize,
    header_size: usize,
} // End of struct TextOffsets.

/// Reads one text field: Unicode when its offset is set, else ANSI when set, else `None`.
fn read_text(
    data: &[u8],
    offsets: TextOffsets,
    structure: &'static str,
) -> Result<Option<DecodedText>, LnkError> {
    let has_unicode = offsets.unicode != 0;
    let has_ansi = offsets.ansi != 0;
    let points_into_header = (has_unicode && offsets.unicode < offsets.header_size)
        || (!has_unicode && has_ansi && offsets.ansi < offsets.header_size);

    if points_into_header {
        return Err(bad_value(structure, offsets.unicode.max(offsets.ansi)));
    } // End of if points_into_header.

    let text: Option<DecodedText> = if has_unicode {
        Some(utf16_z(data, offsets.unicode, structure)?)
    } else if has_ansi {
        Some(ansi_z(data, offsets.ansi, structure)?)
    } else {
        None
    }; // End of if has_unicode.

    Ok(text)
} // End of fn read_text.

/// Reads the share name of the common network relative link, when present.
fn read_net_name(info: &[u8], header: &LinkInfoHeader) -> Result<Option<DecodedText>, LnkError> {
    let has_network = header.flags & COMMON_NETWORK_RELATIVE_LINK != 0;

    if !has_network {
        return Ok(None);
    } // End of if not has_network.

    let size: usize = to_index(
        read_u32(info, header.network_link, NETWORK_LINK)?,
        NETWORK_LINK,
    )?;
    let is_too_small = size < MIN_NETWORK_SIZE;

    if is_too_small {
        return Err(bad_value(NETWORK_LINK, size));
    } // End of if is_too_small.

    let network: &[u8] = slice(info, header.network_link, size, NETWORK_LINK)?;
    let net_name_offset: usize = to_index(read_u32(network, 8, NETWORK_LINK)?, NETWORK_LINK)?;
    let has_unicode = net_name_offset > MIN_NETWORK_SIZE;
    let unicode_offset: usize = if has_unicode {
        to_index(read_u32(network, 0x14, NETWORK_LINK)?, NETWORK_LINK)?
    } else {
        0
    }; // End of if has_unicode.
    let offsets = TextOffsets {
        ansi: net_name_offset,
        unicode: unicode_offset,
        header_size: MIN_NETWORK_SIZE,
    };

    read_text(network, offsets, "net name")
} // End of fn read_net_name.

/// The error for a size or offset that the specification does not allow.
fn bad_value(structure: &'static str, value: usize) -> LnkError {
    let clamped: u32 = u32::try_from(value).unwrap_or(u32::MAX);

    LnkError::BadValue {
        structure,
        value: clamped,
    }
} // End of fn bad_value.
