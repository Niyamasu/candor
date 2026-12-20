//! JPEG: marker segment lengths chain to SOS, then EOI (ITU-T T.81, annex B).
//!
//! The start signature is SOI followed by an APP0 (JFIF), APP1 (Exif) or COM marker
//! (FF D8 FF E0/E1/FE, as PhotoRec matches it). The walk follows every marker segment's
//! length, skips entropy-coded data after each SOS (stuffed FF 00, restart markers and fill
//! bytes are part of it), allows further segments between scans (progressive JPEG) and ends at
//! EOI. Marker codes are checked only as far as the structure needs them: SOI, a reserved code
//! (00 to BF) or EOI before any scan breaks the file. There is no checksum, so a flipped bit in
//! the coded data cannot be detected.

use crate::carve::{Step, StructureCheck, add, capped, conclude, take, u16_be};

/// The fill and marker-prefix byte.
const MARKER_PREFIX: u8 = 0xFF;
/// Start of image.
const SOI: u8 = 0xD8;
/// End of image.
const EOI: u8 = 0xD9;
/// Start of scan.
const SOS: u8 = 0xDA;
/// The fourth bytes the start signature accepts (APP0, APP1, COM).
const START_MARKERS: [u8; 3] = [0xE0, 0xE1, 0xFE];

/// What a marker code means to the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerKind {
    /// EOI.
    End,
    /// RSTn and TEM: no length field.
    Standalone,
    /// A code that cannot appear here.
    Forbidden,
    /// A segment with a length field (SOS included).
    Segment,
} // End of enum MarkerKind.

/// True when `header` starts with FF D8 FF and an APP0, APP1 or COM marker code.
#[must_use]
pub(crate) fn starts(header: &[u8]) -> bool {
    let has_soi = header.starts_with(&[MARKER_PREFIX, SOI, MARKER_PREFIX]);
    let has_start_marker = header
        .get(3)
        .is_some_and(|code| START_MARKERS.contains(code));

    has_soi && has_start_marker
} // End of fn starts.

/// Checks `bytes` against the format's structure; `Valid { length }` ends after EOI.
#[must_use]
pub fn validate(bytes: &[u8]) -> StructureCheck {
    let data: &[u8] = capped(bytes);

    conclude(walk(data), data)
} // End of fn validate.

/// Follows the markers from SOI to EOI.
fn walk(data: &[u8]) -> Step<usize> {
    let soi: &[u8] = take(data, 0, 2)?;
    let is_soi = soi == [MARKER_PREFIX, SOI];

    if !is_soi {
        return Err(0);
    } // End of if not is_soi.

    let mut position: usize = 2;
    let mut has_scan = false;

    loop {
        let (code, marker_at, after): (u8, usize, usize) = next_marker(data, position)?;

        match marker_kind(code) {
            MarkerKind::End => {
                return if has_scan { Ok(after) } else { Err(marker_at) };
            }
            MarkerKind::Standalone => position = after,
            MarkerKind::Forbidden => return Err(marker_at),
            MarkerKind::Segment => {
                let segment_end: usize = segment_end(data, after)?;
                let is_scan = code == SOS;

                position = if is_scan {
                    has_scan = true;
                    scan_end(data, segment_end)?
                } else {
                    segment_end
                }; // End of if is_scan.
            }
        } // End of match marker_kind.
    } // End of loop markers.
} // End of fn walk.

/// The marker at `position`: its code, where it starts and the position after it. Fill bytes
/// (FF FF ...) before the code are skipped.
fn next_marker(data: &[u8], position: usize) -> Step<(u8, usize, usize)> {
    let prefix: &[u8] = take(data, position, 1)?;
    let is_prefix = prefix == [MARKER_PREFIX];

    if !is_prefix {
        return Err(position);
    } // End of if not is_prefix.

    let rest: &[u8] = data.get(add(position, 1)?..).unwrap_or_default();
    let fill: usize = rest
        .iter()
        .take_while(|byte| **byte == MARKER_PREFIX)
        .count();
    let code_at: usize = add(add(position, 1)?, fill)?;
    let code: u8 = take(data, code_at, 1)?.first().copied().ok_or(code_at)?;

    Ok((code, position, add(code_at, 1)?))
} // End of fn next_marker.

/// How the walk treats marker `code`.
fn marker_kind(code: u8) -> MarkerKind {
    match code {
        EOI => MarkerKind::End,
        0x01 | 0xD0..=0xD7 => MarkerKind::Standalone,
        SOI | 0x00 | 0x02..=0xBF => MarkerKind::Forbidden,
        _ => MarkerKind::Segment,
    } // End of match code.
} // End of fn marker_kind.

/// The end of the segment whose length field is at `length_at` (the length counts itself).
fn segment_end(data: &[u8], length_at: usize) -> Step<usize> {
    let length: usize = usize::from(u16_be(data, length_at)?);
    let is_too_short = length < 2;

    if is_too_short {
        return Err(length_at);
    } // End of if is_too_short.

    take(data, length_at, length)?;
    add(length_at, length)
} // End of fn segment_end.

/// The position of the first marker after the entropy-coded data that starts at `from`.
fn scan_end(data: &[u8], from: usize) -> Step<usize> {
    let mut index: usize = from;

    loop {
        let rest: &[u8] = data.get(index..).unwrap_or_default();
        let prefix_at: usize = rest
            .iter()
            .position(|byte| *byte == MARKER_PREFIX)
            .ok_or(data.len())?;
        let prefix_position: usize = add(index, prefix_at)?;
        let code_position: usize = add(prefix_position, 1)?;
        let code: u8 = take(data, code_position, 1)?
            .first()
            .copied()
            .ok_or(code_position)?;

        if is_coded_data(code) {
            index = code_position;
        } else {
            return Ok(prefix_position);
        } // End of if is_coded_data.
    } // End of loop coded data.
} // End of fn scan_end.

/// True when FF followed by `code` belongs to the entropy-coded data (a stuffed zero, a restart
/// marker, or a fill byte before the next marker).
fn is_coded_data(code: u8) -> bool {
    let is_stuffed = code == 0x00;
    let is_restart = (0xD0..=0xD7).contains(&code);
    let is_fill = code == MARKER_PREFIX;

    is_stuffed || is_restart || is_fill
} // End of fn is_coded_data.
