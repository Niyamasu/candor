//! PNG: the 8-byte signature (PNG 5.2), then chunks to IEND (11.2.4); every chunk's length and
//! CRC-32 over its type and data are checked (5.3, 5.5), so any single flipped bit fails.

use crate::carve::{Step, StructureCheck, add, capped, conclude, take, to_usize, u32_be};

/// The PNG signature.
const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
/// The largest chunk length the format allows (2^31 - 1).
const MAX_CHUNK_LENGTH: u32 = 0x7FFF_FFFF;
/// The first chunk.
const IHDR: [u8; 4] = *b"IHDR";
/// The IHDR data length.
const IHDR_LENGTH: u32 = 13;
/// The last chunk.
const IEND: [u8; 4] = *b"IEND";

/// One chunk's header as read.
struct ChunkHeader {
    /// The chunk's start (its length field).
    start: usize,
    /// The data length.
    length: usize,
    /// The chunk type.
    kind: [u8; 4],
} // End of struct ChunkHeader.

/// True when `header` starts with the PNG signature.
#[must_use]
pub(crate) fn starts(header: &[u8]) -> bool {
    header.starts_with(&SIGNATURE)
} // End of fn starts.

/// Checks `bytes` against the format's structure; `Valid { length }` ends after IEND's CRC.
#[must_use]
pub fn validate(bytes: &[u8]) -> StructureCheck {
    let data: &[u8] = capped(bytes);

    conclude(walk(data), data)
} // End of fn validate.

/// Follows the chunks from the signature to IEND.
fn walk(data: &[u8]) -> Step<usize> {
    let signature: &[u8] = take(data, 0, SIGNATURE.len())?;
    let is_png = signature == SIGNATURE;

    if !is_png {
        return Err(0);
    } // End of if not is_png.

    let mut position: usize = SIGNATURE.len();
    let mut is_first = true;

    loop {
        let header: ChunkHeader = read_header(data, position, is_first)?;
        let chunk_end: usize = check_crc(data, &header)?;
        let is_end = header.kind == IEND;

        if is_end {
            let is_empty = header.length == 0;

            return if is_empty {
                Ok(chunk_end)
            } else {
                Err(header.start)
            };
        } // End of if is_end.

        position = chunk_end;
        is_first = false;
    } // End of loop chunks.
} // End of fn walk.

/// Reads and checks the length and type of the chunk at `start`.
fn read_header(data: &[u8], start: usize, is_first: bool) -> Step<ChunkHeader> {
    let raw_length: u32 = u32_be(data, start)?;
    let type_at: usize = add(start, 4)?;
    let kind: [u8; 4] = take(data, type_at, 4)?.try_into().map_err(|_| type_at)?;
    let is_length_allowed = raw_length <= MAX_CHUNK_LENGTH;
    let is_type_letters = kind.iter().all(u8::is_ascii_alphabetic);
    let is_ihdr_misplaced = is_first && (kind != IHDR || raw_length != IHDR_LENGTH);

    if !is_length_allowed {
        return Err(start);
    } // End of if not is_length_allowed.

    if !is_type_letters || is_ihdr_misplaced {
        return Err(type_at);
    } // End of if not is_type_letters.

    let length: usize = to_usize(u64::from(raw_length), start)?;

    Ok(ChunkHeader {
        start,
        length,
        kind,
    })
} // End of fn read_header.

/// Checks the CRC-32 of `header`'s chunk and returns the chunk's end.
fn check_crc(data: &[u8], header: &ChunkHeader) -> Step<usize> {
    let type_at: usize = add(header.start, 4)?;
    let covered_length: usize = add(header.length, 4)?;
    let covered: &[u8] = take(data, type_at, covered_length)?;
    let crc_at: usize = add(type_at, covered_length)?;
    let stored: u32 = u32_be(data, crc_at)?;
    let computed: u32 = crc32fast::hash(covered);
    let is_match = stored == computed;

    if is_match {
        add(crc_at, 4)
    } else {
        Err(crc_at)
    } // End of if is_match.
} // End of fn check_crc.
