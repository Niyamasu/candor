//! [`FormatError`]: the error every Phase 3 byte-format parser returns, and the bounds-checked
//! little-endian field readers those parsers share.

/// Why a registry, IOCTL or JSON byte format could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FormatError {
    /// The input ends before a field the format requires.
    #[error("{format}: needs {needed} bytes, got {available}")]
    Truncated {
        /// The format's name.
        format: &'static str,
        /// The bytes the field needs.
        needed: usize,
        /// The bytes available.
        available: usize,
    },
    /// The input is larger than the parser accepts.
    #[error("{format}: {size} bytes exceeds the limit of {limit}")]
    TooLarge {
        /// The format's name.
        format: &'static str,
        /// The input size.
        size: usize,
        /// The limit.
        limit: usize,
    },
    /// A field holds a value the format does not allow.
    #[error("{format}: invalid {field}")]
    Invalid {
        /// The format's name.
        format: &'static str,
        /// The field.
        field: &'static str,
    },
    /// The input is not well-formed (JSON syntax, an unterminated quote).
    #[error("{format}: malformed input at offset {offset}")]
    Malformed {
        /// The format's name.
        format: &'static str,
        /// The byte or unit offset where parsing failed (0 when unknown).
        offset: usize,
    },
} // End of enum FormatError.

/// Fails with [`FormatError::Truncated`] when `bytes` is shorter than `needed`.
pub(crate) fn require_len(
    bytes: &[u8],
    needed: usize,
    format: &'static str,
) -> Result<(), FormatError> {
    let available: usize = bytes.len();
    let is_short = available < needed;

    if is_short {
        return Err(FormatError::Truncated {
            format,
            needed,
            available,
        });
    } // End of if is_short.

    Ok(())
} // End of fn require_len.

/// The `N` bytes at `offset`, or [`FormatError::Truncated`] when they are not all there.
pub(crate) fn field<const N: usize>(
    bytes: &[u8],
    offset: usize,
    format: &'static str,
) -> Result<[u8; N], FormatError> {
    let end: Option<usize> = offset.checked_add(N);
    let slice: Option<&[u8]> = end.and_then(|end| bytes.get(offset..end));
    let array: Option<[u8; N]> = slice.and_then(|slice| <[u8; N]>::try_from(slice).ok());
    let truncated = FormatError::Truncated {
        format,
        needed: end.unwrap_or(usize::MAX),
        available: bytes.len(),
    };

    array.ok_or(truncated)
} // End of fn field.

/// The byte at `offset`.
pub(crate) fn read_u8(
    bytes: &[u8],
    offset: usize,
    format: &'static str,
) -> Result<u8, FormatError> {
    let [value]: [u8; 1] = field::<1>(bytes, offset, format)?;

    Ok(value)
} // End of fn read_u8.

/// The little-endian `u16` at `offset`.
pub(crate) fn read_u16(
    bytes: &[u8],
    offset: usize,
    format: &'static str,
) -> Result<u16, FormatError> {
    let raw: [u8; 2] = field::<2>(bytes, offset, format)?;

    Ok(u16::from_le_bytes(raw))
} // End of fn read_u16.

/// The little-endian `u32` at `offset`.
pub(crate) fn read_u32(
    bytes: &[u8],
    offset: usize,
    format: &'static str,
) -> Result<u32, FormatError> {
    let raw: [u8; 4] = field::<4>(bytes, offset, format)?;

    Ok(u32::from_le_bytes(raw))
} // End of fn read_u32.

/// The little-endian `u64` at `offset`.
pub(crate) fn read_u64(
    bytes: &[u8],
    offset: usize,
    format: &'static str,
) -> Result<u64, FormatError> {
    let raw: [u8; 8] = field::<8>(bytes, offset, format)?;

    Ok(u64::from_le_bytes(raw))
} // End of fn read_u64.

/// The little-endian `u128` at `offset`.
pub(crate) fn read_u128(
    bytes: &[u8],
    offset: usize,
    format: &'static str,
) -> Result<u128, FormatError> {
    let raw: [u8; 16] = field::<16>(bytes, offset, format)?;

    Ok(u128::from_le_bytes(raw))
} // End of fn read_u128.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_fields_inside_the_input() {
        let bytes: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

        assert_eq!(read_u8(&bytes, 5, "t").unwrap(), 0x06);
        assert_eq!(read_u16(&bytes, 0, "t").unwrap(), 0x0201);
        assert_eq!(read_u32(&bytes, 2, "t").unwrap(), 0x0605_0403);
    } // End of fn reads_little_endian_fields_inside_the_input.

    #[test]
    fn a_field_past_the_end_or_overflowing_is_truncated() {
        let bytes: [u8; 4] = [0; 4];
        let past_end = read_u32(&bytes, 1, "t").unwrap_err();
        let overflow = read_u64(&bytes, usize::MAX - 2, "t").unwrap_err();

        assert_eq!(
            past_end,
            FormatError::Truncated {
                format: "t",
                needed: 5,
                available: 4
            }
        );
        assert!(matches!(overflow, FormatError::Truncated { .. }));
        assert!(require_len(&bytes, 5, "t").is_err());
        assert!(require_len(&bytes, 4, "t").is_ok());
    } // End of fn a_field_past_the_end_or_overflowing_is_truncated.
} // End of mod tests.
