//! Recycle Bin `$I` records, versions 1 (Vista) and 2 (Windows 10), part H.2.1. All fields are
//! little-endian; invalid UTF-16 is kept as raw code units.
//!
//! | Offset | v1                               | v2                              |
//! |--------|----------------------------------|---------------------------------|
//! | 0      | u64 version = 1                  | u64 version = 2                 |
//! | 8      | u64 original size                | u64 original size               |
//! | 16     | FILETIME deletion time (UTC)     | FILETIME deletion time (UTC)    |
//! | 24     | 520-byte UTF-16LE path field     | u32 path length in characters   |
//! | 28     | -                                | UTF-16LE path, null-terminated  |
//!
//! Unknown versions, paths that run past the buffer and records over
//! [`MAX_RECYCLE_INFO_BYTES`] are refused.

use crate::format_error::{FormatError, field, read_u32, read_u64};

/// The largest `$I` record accepted.
pub const MAX_RECYCLE_INFO_BYTES: usize = 64 * 1024;

/// The format name used in errors.
const FORMAT: &str = "recycle bin $I";

/// Offset of the version field.
const VERSION_OFFSET: usize = 0;

/// Offset of the original size.
const SIZE_OFFSET: usize = 8;

/// Offset of the deletion time.
const DELETED_AT_OFFSET: usize = 16;

/// Offset of the v1 path field and of the v2 length field.
const PATH_FIELD_OFFSET: usize = 24;

/// Size of the fixed v1 path field in bytes (260 UTF-16 units).
const V1_PATH_FIELD_BYTES: usize = 520;

/// Offset of the v2 path.
const V2_PATH_OFFSET: usize = 28;

/// The `$I` layout version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecycleInfoVersion {
    /// Version 1: fixed 520-byte path field at offset 24.
    V1,
    /// Version 2: path length in characters at offset 24, path from offset 28.
    V2,
} // End of enum RecycleInfoVersion.

/// One parsed `$I` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleInfo {
    /// The layout version.
    pub version: RecycleInfoVersion,
    /// The original size in bytes.
    pub original_size: u64,
    /// The deletion time (FILETIME, UTC).
    pub deleted_at: u64,
    /// The original path, exact UTF-16 without the terminating null.
    pub original_path: Vec<u16>,
} // End of struct RecycleInfo.

/// Parses a `$I` record.
///
/// # Errors
///
/// [`FormatError::TooLarge`] for a record over [`MAX_RECYCLE_INFO_BYTES`],
/// [`FormatError::Truncated`] for a header or path that runs past the buffer, and
/// [`FormatError::Invalid`] for an unknown version, an empty path or a v1 path field with no
/// terminating null.
pub fn parse_info(bytes: &[u8]) -> Result<RecycleInfo, FormatError> {
    check_size(bytes)?;

    let version: RecycleInfoVersion = parse_version(bytes)?;
    let original_size: u64 = read_u64(bytes, SIZE_OFFSET, FORMAT)?;
    let deleted_at: u64 = read_u64(bytes, DELETED_AT_OFFSET, FORMAT)?;
    let original_path: Vec<u16> = match version {
        RecycleInfoVersion::V1 => parse_v1_path(bytes)?,
        RecycleInfoVersion::V2 => parse_v2_path(bytes)?,
    }; // End of match version.

    Ok(RecycleInfo {
        version,
        original_size,
        deleted_at,
        original_path,
    })
} // End of fn parse_info.

/// Refuses a record over the size limit.
fn check_size(bytes: &[u8]) -> Result<(), FormatError> {
    let size: usize = bytes.len();
    let is_too_large = size > MAX_RECYCLE_INFO_BYTES;

    if is_too_large {
        return Err(FormatError::TooLarge {
            format: FORMAT,
            size,
            limit: MAX_RECYCLE_INFO_BYTES,
        });
    } // End of if is_too_large.

    Ok(())
} // End of fn check_size.

/// Reads the version field; only 1 and 2 are known.
fn parse_version(bytes: &[u8]) -> Result<RecycleInfoVersion, FormatError> {
    let raw: u64 = read_u64(bytes, VERSION_OFFSET, FORMAT)?;

    match raw {
        1 => Ok(RecycleInfoVersion::V1),
        2 => Ok(RecycleInfoVersion::V2),
        _ => Err(FormatError::Invalid {
            format: FORMAT,
            field: "version",
        }),
    } // End of match raw.
} // End of fn parse_version.

/// Reads the fixed v1 path field: the units before the first null.
fn parse_v1_path(bytes: &[u8]) -> Result<Vec<u16>, FormatError> {
    let raw: [u8; V1_PATH_FIELD_BYTES] =
        field::<V1_PATH_FIELD_BYTES>(bytes, PATH_FIELD_OFFSET, FORMAT)?;
    let mut units: Vec<u16> = utf16_units(&raw);
    let Some(terminator) = units.iter().position(|unit| *unit == 0) else {
        return Err(FormatError::Invalid {
            format: FORMAT,
            field: "path terminator",
        });
    }; // End of let-else terminator.

    units.truncate(terminator);
    non_empty_path(units)
} // End of fn parse_v1_path.

/// Reads the v2 path: `length` characters from offset 28, up to the first null.
fn parse_v2_path(bytes: &[u8]) -> Result<Vec<u16>, FormatError> {
    let length: u32 = read_u32(bytes, PATH_FIELD_OFFSET, FORMAT)?;
    let path_bytes: &[u8] = v2_path_bytes(bytes, length)?;
    let mut units: Vec<u16> = utf16_units(path_bytes);
    let end: usize = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());

    units.truncate(end);
    non_empty_path(units)
} // End of fn parse_v2_path.

/// The bytes of a v2 path of `length` characters, refused when they run past the buffer.
fn v2_path_bytes(bytes: &[u8], length: u32) -> Result<&[u8], FormatError> {
    let available: usize = bytes.len();
    let byte_length: Option<usize> = usize::try_from(length)
        .ok()
        .and_then(|characters| characters.checked_mul(2));
    let end: Option<usize> = byte_length.and_then(|count| V2_PATH_OFFSET.checked_add(count));
    let slice: Option<&[u8]> = end.and_then(|end| bytes.get(V2_PATH_OFFSET..end));

    slice.ok_or(FormatError::Truncated {
        format: FORMAT,
        needed: end.unwrap_or(usize::MAX),
        available,
    })
} // End of fn v2_path_bytes.

/// Decodes little-endian UTF-16 code units (an odd trailing byte is ignored).
fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _odd_byte): (&[[u8; 2]], &[u8]) = bytes.as_chunks::<2>();

    pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect()
} // End of fn utf16_units.

/// Refuses an empty path: a record with no original path cannot be matched or restored.
fn non_empty_path(path: Vec<u16>) -> Result<Vec<u16>, FormatError> {
    let is_empty = path.is_empty();

    if is_empty {
        return Err(FormatError::Invalid {
            format: FORMAT,
            field: "path",
        });
    } // End of if is_empty.

    Ok(path)
} // End of fn non_empty_path.

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// `C:\a.txt` as UTF-16LE with its terminating null (9 units).
    const PATH_UTF16: [u8; 18] = [
        0x43, 0x00, 0x3A, 0x00, 0x5C, 0x00, 0x61, 0x00, 0x2E, 0x00, 0x74, 0x00, 0x78, 0x00, 0x74,
        0x00, 0x00, 0x00,
    ];

    /// Golden v2 record: size 0x1234, FILETIME 0x01DA_0102_0304_0506, length 9, `C:\a.txt`.
    const GOLDEN_V2: [u8; 46] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // version 2
        0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // size
        0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0xDA, 0x01, // deletion time
        0x09, 0x00, 0x00, 0x00, // path length in characters
        0x43, 0x00, 0x3A, 0x00, 0x5C, 0x00, 0x61, 0x00, 0x2E, 0x00, 0x74, 0x00, 0x78, 0x00, 0x74,
        0x00, 0x00, 0x00,
    ];

    /// Golden v1 header: size 0x1234, FILETIME 0x01DA_0102_0304_0506.
    const GOLDEN_V1_HEADER: [u8; 24] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // version 1
        0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // size
        0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0xDA, 0x01, // deletion time
    ];

    fn golden_v1() -> Vec<u8> {
        let mut bytes: Vec<u8> = GOLDEN_V1_HEADER.to_vec();
        bytes.extend_from_slice(&PATH_UTF16);
        bytes.resize(PATH_FIELD_OFFSET + V1_PATH_FIELD_BYTES, 0);
        bytes
    }

    fn expected_path() -> Vec<u16> {
        "C:\\a.txt".encode_utf16().collect()
    }

    #[test]
    fn golden_v1_parses() {
        let info = parse_info(&golden_v1()).unwrap();

        assert_eq!(info.version, RecycleInfoVersion::V1);
        assert_eq!(info.original_size, 0x1234);
        assert_eq!(info.deleted_at, 0x01DA_0102_0304_0506);
        assert_eq!(info.original_path, expected_path());
    }

    #[test]
    fn golden_v2_parses() {
        let info = parse_info(&GOLDEN_V2).unwrap();

        assert_eq!(info.version, RecycleInfoVersion::V2);
        assert_eq!(info.original_size, 0x1234);
        assert_eq!(info.deleted_at, 0x01DA_0102_0304_0506);
        assert_eq!(info.original_path, expected_path());
    }

    #[test]
    fn every_truncation_of_v2_is_refused() {
        for length in 0..GOLDEN_V2.len() {
            let result = parse_info(&GOLDEN_V2[..length]);

            assert!(
                matches!(result, Err(FormatError::Truncated { .. })),
                "length {length}: {result:?}"
            );
        }
    }

    #[test]
    fn every_truncation_of_v1_is_refused() {
        let bytes = golden_v1();

        for length in 0..bytes.len() {
            let result = parse_info(&bytes[..length]);

            assert!(
                matches!(result, Err(FormatError::Truncated { .. })),
                "{length}"
            );
        }
    }

    #[test]
    fn v2_length_past_the_buffer_is_refused() {
        let mut bytes = GOLDEN_V2.to_vec();
        bytes[24] = 0xFF;
        bytes[25] = 0xFF;
        bytes[26] = 0xFF;
        bytes[27] = 0xFF;

        assert!(matches!(
            parse_info(&bytes),
            Err(FormatError::Truncated { .. })
        ));
    }

    #[test]
    fn unknown_versions_are_refused() {
        for version in [0_u8, 3, 0xFF] {
            let mut bytes = GOLDEN_V2.to_vec();
            bytes[0] = version;

            assert!(matches!(
                parse_info(&bytes),
                Err(FormatError::Invalid {
                    field: "version",
                    ..
                })
            ));
        }
    }

    #[test]
    fn v1_without_terminator_is_refused() {
        let mut bytes = GOLDEN_V1_HEADER.to_vec();
        bytes.resize(PATH_FIELD_OFFSET + V1_PATH_FIELD_BYTES, 0x41);

        assert!(matches!(
            parse_info(&bytes),
            Err(FormatError::Invalid {
                field: "path terminator",
                ..
            })
        ));
    }

    #[test]
    fn empty_path_is_refused() {
        let mut bytes = GOLDEN_V2[..28].to_vec();
        bytes[24] = 1;
        bytes.extend_from_slice(&[0, 0]);

        assert!(matches!(
            parse_info(&bytes),
            Err(FormatError::Invalid { field: "path", .. })
        ));
    }

    #[test]
    fn unpaired_surrogates_are_kept_as_raw_units() {
        let mut bytes = GOLDEN_V2[..24].to_vec();
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(&[0x00, 0xD8, 0x41, 0x00, 0x00, 0x00]);

        let info = parse_info(&bytes).unwrap();

        assert_eq!(info.original_path, vec![0xD800, 0x0041]);
    }

    #[test]
    fn v2_without_terminator_keeps_every_declared_unit() {
        let mut bytes = GOLDEN_V2[..24].to_vec();
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&[0x41, 0x00, 0x42, 0x00]);

        assert_eq!(parse_info(&bytes).unwrap().original_path, vec![0x41, 0x42]);
    }

    #[test]
    fn oversized_record_is_refused() {
        let bytes = vec![0_u8; MAX_RECYCLE_INFO_BYTES + 1];

        assert!(matches!(
            parse_info(&bytes),
            Err(FormatError::TooLarge { .. })
        ));
    }

    #[test]
    fn seed_corpus_replays_without_panic() {
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fuzz")
            .join("corpus")
            .join("recycle_info");
        let mut replayed = 0_usize;
        let mut parsed = 0_usize;

        for entry in std::fs::read_dir(&folder).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();

            parsed += usize::from(parse_info(&bytes).is_ok());
            replayed += 1;
        }

        assert!(replayed >= 4, "seed corpus has {replayed} files");
        assert!(parsed >= 2, "the v1 and v2 seeds must parse");
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1200)) {
            let _result = parse_info(&bytes);
        }

        #[test]
        fn arbitrary_v2_bodies_never_panic(
            length in any::<u32>(),
            body in proptest::collection::vec(any::<u8>(), 0..600),
        ) {
            let mut bytes = GOLDEN_V2[..24].to_vec();
            bytes.extend_from_slice(&length.to_le_bytes());
            bytes.extend_from_slice(&body);

            if let Ok(info) = parse_info(&bytes) {
                prop_assert!(info.original_path.len() <= body.len() / 2);
            }
        }
    }
}
