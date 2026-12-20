//! Carving signatures and structure validators (part H.2.4): JPEG, PNG, ZIP/OOXML, PDF and
//! MP4/MOV. Signatures and validators are code, not rule files.
//!
//! Every validator reads at most [`MAX_CARVE_BYTES`] of its input, uses checked offset
//! arithmetic only, and reports a structure that runs past the end of its input as
//! [`StructureCheck::Invalid`] with `offset` equal to the (capped) input length. A caller that
//! holds more bytes can therefore read further and validate again; any smaller offset is a
//! break inside the data it was given.

use serde::{Deserialize, Serialize};

pub mod jpeg;
pub mod mp4;
pub mod pdf;
pub mod png;
pub mod zip;

#[cfg(test)]
mod tests;

/// The largest file a validator reads (64 MiB); a longer file is cut there and reported.
pub const MAX_CARVE_BYTES: usize = 64 * 1024 * 1024;

/// The most header bytes [`detect`] looks at (a shorter header can still match).
pub const SIGNATURE_BYTES: usize = 8;

/// A carved file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CarveFormat {
    /// JPEG (FF D8 FF E0/E1/FE ... FF D9).
    Jpeg,
    /// PNG (signature ... IEND).
    Png,
    /// ZIP and OOXML (local header ... end of central directory).
    Zip,
    /// PDF (`%PDF-` ... `%%EOF`).
    Pdf,
    /// MP4 and MOV (`ftyp` box first).
    Mp4,
} // End of enum CarveFormat.

/// The result of checking a file's structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "check", rename_all = "kebab-case")]
pub enum StructureCheck {
    /// The structure is whole; it ends `length` bytes from the start.
    Valid {
        /// Where the structure ends.
        length: u64,
    },
    /// The structure breaks at `offset` (truncated, a bad length, a bad CRC).
    Invalid {
        /// The first offset that does not fit the format.
        offset: u64,
    },
} // End of enum StructureCheck.

/// The format whose start signature `header` begins with.
#[must_use]
pub fn detect(header: &[u8]) -> Option<CarveFormat> {
    if jpeg::starts(header) {
        Some(CarveFormat::Jpeg)
    } else if png::starts(header) {
        Some(CarveFormat::Png)
    } else if zip::starts(header) {
        Some(CarveFormat::Zip)
    } else if pdf::starts(header) {
        Some(CarveFormat::Pdf)
    } else if mp4::starts(header) {
        Some(CarveFormat::Mp4)
    } else {
        None
    } // End of if jpeg::starts.
} // End of fn detect.

/// Checks `bytes` (a file's start, at most [`MAX_CARVE_BYTES`]) against `format`.
#[must_use]
pub fn validate(format: CarveFormat, bytes: &[u8]) -> StructureCheck {
    match format {
        CarveFormat::Jpeg => jpeg::validate(bytes),
        CarveFormat::Png => png::validate(bytes),
        CarveFormat::Zip => zip::validate(bytes),
        CarveFormat::Pdf => pdf::validate(bytes),
        CarveFormat::Mp4 => mp4::validate(bytes),
    } // End of match format.
} // End of fn validate.

/// A validator step: `Ok` carries a position, `Err` the first offset that does not fit.
pub(crate) type Step<T> = Result<T, usize>;

/// The first [`MAX_CARVE_BYTES`] of `bytes`.
pub(crate) fn capped(bytes: &[u8]) -> &[u8] {
    bytes.get(..MAX_CARVE_BYTES).unwrap_or(bytes)
} // End of fn capped.

/// Turns a validator's walk over `data` into a [`StructureCheck`]; an offset computed past the
/// data's end (a length field pointing outside it) is reported as the data's end, which is
/// where the structure stops fitting.
pub(crate) fn conclude(outcome: Step<usize>, data: &[u8]) -> StructureCheck {
    match outcome {
        Ok(end) => StructureCheck::Valid {
            length: to_u64(end.min(data.len())),
        },
        Err(offset) => StructureCheck::Invalid {
            offset: to_u64(offset.min(data.len())),
        },
    } // End of match outcome.
} // End of fn conclude.

/// `value` as `u64` (saturating; `usize` is at most 64 bits on every supported target).
pub(crate) fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn to_u64.

/// `at + length`, or `Err(at)` on overflow.
pub(crate) fn add(at: usize, length: usize) -> Step<usize> {
    at.checked_add(length).ok_or(at)
} // End of fn add.

/// The `length` bytes at `at`; `Err(data.len())` when they run past the end (truncated).
pub(crate) fn take(data: &[u8], at: usize, length: usize) -> Step<&[u8]> {
    let end: usize = add(at, length)?;

    data.get(at..end).ok_or(data.len())
} // End of fn take.

/// The `N` bytes at `at` as an array.
fn array<const N: usize>(data: &[u8], at: usize) -> Step<[u8; N]> {
    let slice: &[u8] = take(data, at, N)?;

    <[u8; N]>::try_from(slice).map_err(|_| at)
} // End of fn array.

/// The big-endian `u16` at `at`.
pub(crate) fn u16_be(data: &[u8], at: usize) -> Step<u16> {
    array::<2>(data, at).map(u16::from_be_bytes)
} // End of fn u16_be.

/// The big-endian `u32` at `at`.
pub(crate) fn u32_be(data: &[u8], at: usize) -> Step<u32> {
    array::<4>(data, at).map(u32::from_be_bytes)
} // End of fn u32_be.

/// The big-endian `u64` at `at`.
pub(crate) fn u64_be(data: &[u8], at: usize) -> Step<u64> {
    array::<8>(data, at).map(u64::from_be_bytes)
} // End of fn u64_be.

/// The little-endian `u16` at `at`.
pub(crate) fn u16_le(data: &[u8], at: usize) -> Step<u16> {
    array::<2>(data, at).map(u16::from_le_bytes)
} // End of fn u16_le.

/// The little-endian `u32` at `at`.
pub(crate) fn u32_le(data: &[u8], at: usize) -> Step<u32> {
    array::<4>(data, at).map(u32::from_le_bytes)
} // End of fn u32_le.

/// A length read from the data as `usize`, or `Err(at)` when it does not fit.
pub(crate) fn to_usize(value: u64, at: usize) -> Step<usize> {
    usize::try_from(value).map_err(|_| at)
} // End of fn to_usize.

/// The first position at or after `from` where `needle` starts, in `data`.
pub(crate) fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let rest: &[u8] = data.get(from..)?;
    let is_searchable = !needle.is_empty();

    if is_searchable {
        let found: usize = rest
            .windows(needle.len())
            .position(|window| window == needle)?;

        from.checked_add(found)
    } else {
        None
    } // End of if is_searchable.
} // End of fn find.
