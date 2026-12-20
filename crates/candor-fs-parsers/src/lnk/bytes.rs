//! Bounds-checked little-endian reads and string decoding over untrusted bytes.
//!
//! Every read names the structure it belongs to, so a malformed file yields an error that
//! says where the input ended or pointed outside itself.

use super::LnkError;

/// Text decoded from a shortcut, with a note on whether the decoding is exact.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DecodedText {
    /// The decoded text.
    pub text: String,
    /// False when the bytes could not be decoded exactly: ANSI text with bytes above 0x7F
    /// (its code page is not stored in the file) or UTF-16 with unpaired surrogates.
    pub exact: bool,
} // End of struct DecodedText.

/// Returns `length` bytes at `offset`, or an error naming `structure`.
pub(crate) fn slice<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    structure: &'static str,
) -> Result<&'a [u8], LnkError> {
    let out_of_bounds = LnkError::OutOfBounds {
        structure,
        offset,
        length,
    };
    let end: usize = offset.checked_add(length).ok_or(out_of_bounds.clone())?;

    data.get(offset..end).ok_or(out_of_bounds)
} // End of fn slice.

/// Reads a little-endian `u16` at `offset`.
pub(crate) fn read_u16(
    data: &[u8],
    offset: usize,
    structure: &'static str,
) -> Result<u16, LnkError> {
    let bytes: &[u8] = slice(data, offset, 2, structure)?;
    let array: [u8; 2] = bytes.try_into().map_err(|_| LnkError::OutOfBounds {
        structure,
        offset,
        length: 2,
    })?;

    Ok(u16::from_le_bytes(array))
} // End of fn read_u16.

/// Reads a little-endian `u32` at `offset`.
pub(crate) fn read_u32(
    data: &[u8],
    offset: usize,
    structure: &'static str,
) -> Result<u32, LnkError> {
    let bytes: &[u8] = slice(data, offset, 4, structure)?;
    let array: [u8; 4] = bytes.try_into().map_err(|_| LnkError::OutOfBounds {
        structure,
        offset,
        length: 4,
    })?;

    Ok(u32::from_le_bytes(array))
} // End of fn read_u32.

/// Converts a `u32` read from the file to an index.
pub(crate) fn to_index(value: u32, structure: &'static str) -> Result<usize, LnkError> {
    usize::try_from(value).map_err(|_| LnkError::BadValue { structure, value })
} // End of fn to_index.

/// Decodes NUL-terminated ANSI text starting at `offset` inside `data`.
///
/// The code page is not stored in the file, so bytes above 0x7F are decoded as Latin-1 and
/// the result is marked inexact.
pub(crate) fn ansi_z(
    data: &[u8],
    offset: usize,
    structure: &'static str,
) -> Result<DecodedText, LnkError> {
    let rest: &[u8] = data.get(offset..).ok_or(LnkError::OutOfBounds {
        structure,
        offset,
        length: 1,
    })?;
    let length: usize = rest
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(LnkError::Unterminated { structure })?;
    let bytes: &[u8] = slice(rest, 0, length, structure)?;

    Ok(decode_ansi(bytes))
} // End of fn ansi_z.

/// Decodes NUL-terminated UTF-16LE text starting at `offset` inside `data`.
pub(crate) fn utf16_z(
    data: &[u8],
    offset: usize,
    structure: &'static str,
) -> Result<DecodedText, LnkError> {
    let rest: &[u8] = data.get(offset..).ok_or(LnkError::OutOfBounds {
        structure,
        offset,
        length: 2,
    })?;
    let units: Vec<u16> = rest
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    let terminator_offset: usize = units.len().saturating_mul(2);
    let has_terminator = rest.len() >= terminator_offset.saturating_add(2);

    if !has_terminator {
        return Err(LnkError::Unterminated { structure });
    } // End of if not has_terminator.

    Ok(decode_utf16(&units))
} // End of fn utf16_z.

/// Decodes `count` characters at `offset`: UTF-16LE units when `is_unicode`, else ANSI bytes.
/// Returns the text and the offset just past it.
pub(crate) fn counted(
    data: &[u8],
    offset: usize,
    count: usize,
    encoding: TextEncoding,
) -> Result<(DecodedText, usize), LnkError> {
    const STRUCTURE: &str = "string data";

    let unit_size: usize = encoding.unit_size();
    let length: usize = count.checked_mul(unit_size).ok_or(LnkError::OutOfBounds {
        structure: STRUCTURE,
        offset,
        length: usize::MAX,
    })?;
    let bytes: &[u8] = slice(data, offset, length, STRUCTURE)?;
    let text: DecodedText = match encoding {
        TextEncoding::Utf16 => decode_utf16_bytes(bytes),
        TextEncoding::Ansi => decode_ansi(bytes),
    }; // End of match encoding.
    let next: usize = offset.saturating_add(length);

    Ok((text, next))
} // End of fn counted.

/// How the string-data section stores its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextEncoding {
    /// One byte per character in the system code page.
    Ansi,
    /// UTF-16 little endian.
    Utf16,
} // End of enum TextEncoding.

impl TextEncoding {
    /// Bytes per character unit.
    fn unit_size(self) -> usize {
        match self {
            Self::Ansi => 1,
            Self::Utf16 => 2,
        } // End of match self.
    } // End of fn unit_size.
} // End of impl TextEncoding.

/// Decodes ANSI bytes as Latin-1; exact only when every byte is ASCII.
fn decode_ansi(bytes: &[u8]) -> DecodedText {
    let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
    let exact = bytes.is_ascii();

    DecodedText { text, exact }
} // End of fn decode_ansi.

/// Decodes UTF-16LE bytes (an odd trailing byte is ignored and makes the result inexact).
fn decode_utf16_bytes(bytes: &[u8]) -> DecodedText {
    let (pairs, odd_tail) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let has_odd_byte = !odd_tail.is_empty();
    let decoded: DecodedText = decode_utf16(&units);
    let exact = decoded.exact && !has_odd_byte;

    DecodedText {
        text: decoded.text,
        exact,
    }
} // End of fn decode_utf16_bytes.

/// Decodes UTF-16 units; unpaired surrogates become U+FFFD and make the result inexact.
fn decode_utf16(units: &[u16]) -> DecodedText {
    let mut exact = true;
    let text: String = char::decode_utf16(units.iter().copied())
        .map(|decoded| {
            decoded.unwrap_or_else(|_| {
                exact = false;
                char::REPLACEMENT_CHARACTER
            })
        })
        .collect();

    DecodedText { text, exact }
} // End of fn decode_utf16.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let data = [1_u8, 0, 0, 0];

        assert_eq!(read_u32(&data, 0, "t"), Ok(1));
        assert!(matches!(
            read_u32(&data, 1, "t"),
            Err(LnkError::OutOfBounds { .. })
        ));
        assert!(matches!(
            read_u16(&data, usize::MAX, "t"),
            Err(LnkError::OutOfBounds { .. })
        ));
    } // End of fn reads_are_bounds_checked.

    #[test]
    fn ansi_needs_a_terminator_and_marks_non_ascii() {
        let plain = ansi_z(b"C:\\a\0rest", 0, "t").unwrap();
        let accented = ansi_z(&[0x43, 0xE9, 0], 0, "t").unwrap();

        assert_eq!(plain.text, "C:\\a");
        assert!(plain.exact);
        assert!(!accented.exact);
        assert_eq!(
            ansi_z(b"abc", 0, "t"),
            Err(LnkError::Unterminated { structure: "t" })
        );
    } // End of fn ansi_needs_a_terminator_and_marks_non_ascii.

    #[test]
    fn utf16_decodes_and_flags_unpaired_surrogates() {
        let good = utf16_z(&[0x41, 0, 0x42, 0, 0, 0], 0, "t").unwrap();
        let bad = utf16_z(&[0x00, 0xD8, 0, 0], 0, "t").unwrap();

        assert_eq!(good.text, "AB");
        assert!(good.exact);
        assert!(!bad.exact);
        assert!(utf16_z(&[0x41, 0], 0, "t").is_err());
    } // End of fn utf16_decodes_and_flags_unpaired_surrogates.

    #[test]
    fn counted_strings_check_their_length() {
        let (text, next) = counted(&[0x61, 0, 0x62, 0], 0, 2, TextEncoding::Utf16).unwrap();

        assert_eq!(text.text, "ab");
        assert_eq!(next, 4);
        assert!(counted(&[0x61], 0, 2, TextEncoding::Ansi).is_err());
        assert!(counted(&[], 0, usize::MAX, TextEncoding::Utf16).is_err());
    } // End of fn counted_strings_check_their_length.
} // End of mod tests.
