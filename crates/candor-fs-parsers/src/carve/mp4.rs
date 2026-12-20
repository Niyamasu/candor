//! MP4 and MOV (ISO/IEC 14496-12 and QuickTime; the specification was not opened, so the
//! checks are deliberately narrow): an `ftyp` box first (printable brands, whole entries),
//! then top-level boxes whose sizes tile the data, a `moov` box among them, and every chunk
//! offset in the sample tables (`moov/trak/mdia/minf/stbl/stco` or `co64`) inside the boxes
//! found.
//!
//! The file ends where the next bytes are not a known top-level box. A box of size 0 ("to the
//! end of the file") cannot be bounded in carved data and breaks the structure. There is no
//! checksum: a flipped bit inside media data cannot be detected.

use crate::carve::{
    Step, StructureCheck, add, capped, conclude, take, to_u64, to_usize, u32_be, u64_be,
};

/// The file-type box, always first.
const FTYP: [u8; 4] = *b"ftyp";
/// The movie box.
const MOOV: [u8; 4] = *b"moov";
/// Track, media, media information and sample table boxes, in nesting order.
const SAMPLE_TABLE_PATH: [[u8; 4]; 4] = [*b"trak", *b"mdia", *b"minf", *b"stbl"];
/// 32-bit chunk offsets.
const STCO: [u8; 4] = *b"stco";
/// 64-bit chunk offsets.
const CO64: [u8; 4] = *b"co64";
/// The top-level box types the walk accepts after `ftyp`.
const TOP_LEVEL: [[u8; 4]; 17] = [
    *b"ftyp", *b"pdin", *b"moov", *b"moof", *b"mfra", *b"mdat", *b"free", *b"skip", *b"meta",
    *b"styp", *b"sidx", *b"ssix", *b"prft", *b"emsg", *b"uuid", *b"wide", *b"udta",
];
/// The size of a box header with a 32-bit size.
const HEADER_BYTES: usize = 8;
/// The size of a box header with a 64-bit size.
const LARGE_HEADER_BYTES: usize = 16;
/// The size of a brand and of the minor version in `ftyp`.
const BRAND_BYTES: usize = 4;
/// The full-box header (version and flags) and entry count before chunk offsets.
const OFFSET_TABLE_HEADER_BYTES: usize = 8;

/// One box as read.
struct BoxHeader {
    /// Where the box starts.
    start: usize,
    /// Its type.
    kind: [u8; 4],
    /// Where its body starts.
    body: usize,
    /// Where it ends.
    end: usize,
} // End of struct BoxHeader.

/// True when `header` has `ftyp` at offset 4.
#[must_use]
pub(crate) fn starts(header: &[u8]) -> bool {
    header.get(4..8).is_some_and(|kind| kind == FTYP)
} // End of fn starts.

/// Checks `bytes` against the format's structure; `Valid { length }` ends after the last
/// top-level box.
#[must_use]
pub fn validate(bytes: &[u8]) -> StructureCheck {
    let data: &[u8] = capped(bytes);

    conclude(walk(data), data)
} // End of fn validate.

/// Walks the top-level boxes and checks the movie box's chunk offsets.
fn walk(data: &[u8]) -> Step<usize> {
    let first_kind: &[u8] = take(data, 4, 4)?;
    let is_ftyp = first_kind == FTYP;

    if !is_ftyp {
        return Err(4);
    } // End of if not is_ftyp.

    check_file_type(data, &read_box(data, 0, data.len())?)?;

    let (structure_end, movie): (usize, Option<BoxHeader>) = top_level_boxes(data)?;
    let is_at_data_end = structure_end == data.len();
    let Some(movie) = movie else {
        return Err(structure_end);
    }; // End of let-else movie.

    check_container(data, &movie, &SAMPLE_TABLE_PATH, structure_end).map_err(|offset| {
        if is_at_data_end { data.len() } else { offset } // End of if is_at_data_end.
    })?;
    Ok(structure_end)
} // End of fn walk.

/// Checks the `ftyp` body: a major brand, a minor version, then whole 4-byte compatible brands,
/// every brand printable ASCII.
fn check_file_type(data: &[u8], file_type: &BoxHeader) -> Step<()> {
    let body: &[u8] = data.get(file_type.body..file_type.end).unwrap_or_default();
    let brands_length: usize = body
        .len()
        .checked_sub(2 * BRAND_BYTES)
        .ok_or(file_type.start)?;
    let is_whole = brands_length.is_multiple_of(BRAND_BYTES);
    let major: &[u8] = body.get(..BRAND_BYTES).unwrap_or_default();
    let compatible: &[u8] = body.get(2 * BRAND_BYTES..).unwrap_or_default();
    let is_printable = major
        .iter()
        .chain(compatible)
        .all(|byte| (0x20..=0x7E).contains(byte));

    if is_whole && is_printable {
        Ok(())
    } else {
        Err(file_type.start)
    } // End of if is_whole.
} // End of fn check_file_type.

/// The end of the top-level boxes and the movie box among them.
fn top_level_boxes(data: &[u8]) -> Step<(usize, Option<BoxHeader>)> {
    let mut position: usize = 0;
    let mut movie: Option<BoxHeader> = None;

    while position < data.len() {
        let kind: &[u8] = take(data, add(position, 4)?, 4)?;
        let is_known = TOP_LEVEL.iter().any(|known| known == kind);

        if !is_known {
            break;
        } // End of if not is_known.

        let header: BoxHeader = read_box(data, position, data.len())?;

        position = header.end;

        if header.kind == MOOV {
            movie = Some(header);
        } // End of if MOOV.
    } // End of while position.

    Ok((position, movie))
} // End of fn top_level_boxes.

/// Reads the box at `at`, which must end by `limit` (its parent's end, or the data end).
fn read_box(data: &[u8], at: usize, limit: usize) -> Step<BoxHeader> {
    let size32: u32 = u32_be(data, at)?;
    let kind: [u8; 4] = take(data, add(at, 4)?, 4)?.try_into().map_err(|_| at)?;
    let (header_bytes, size): (usize, u64) = match size32 {
        0 => return Err(at),
        1 => (LARGE_HEADER_BYTES, u64_be(data, add(at, HEADER_BYTES)?)?),
        _ => (HEADER_BYTES, u64::from(size32)),
    }; // End of match size32.
    let is_too_small = size < to_u64(header_bytes);

    if is_too_small {
        return Err(at);
    } // End of if is_too_small.

    let end: usize = add(at, to_usize(size, at)?)?;
    let is_inside = end <= limit;
    let is_top_level = limit == data.len();

    if !is_inside {
        return Err(if is_top_level { data.len() } else { at });
    } // End of if not is_inside.

    Ok(BoxHeader {
        start: at,
        kind,
        body: add(at, header_bytes)?,
        end,
    })
} // End of fn read_box.

/// Descends `path` from `container` to the sample tables and checks their chunk offsets.
fn check_container(
    data: &[u8],
    container: &BoxHeader,
    path: &[[u8; 4]],
    structure_end: usize,
) -> Step<()> {
    let mut position: usize = container.body;

    while position < container.end {
        let child: BoxHeader = read_box(data, position, container.end)?;

        match path.split_first() {
            Some((wanted, rest)) if child.kind == *wanted => {
                check_container(data, &child, rest, structure_end)?;
            }
            Some(_) => {}
            None => check_offset_table(data, &child, structure_end)?,
        } // End of match path.

        position = child.end;
    } // End of while position.

    Ok(())
} // End of fn check_container.

/// Checks that every entry of an `stco` or `co64` box points inside the structure.
fn check_offset_table(data: &[u8], table: &BoxHeader, structure_end: usize) -> Step<()> {
    let width: usize = if table.kind == STCO {
        4
    } else if table.kind == CO64 {
        8
    } else {
        return Ok(());
    }; // End of if STCO.
    let count: usize = to_usize(u64::from(u32_be(data, add(table.body, 4)?)?), table.start)?;
    let entries_at: usize = add(table.body, OFFSET_TABLE_HEADER_BYTES)?;
    let entries_bytes: usize = count.checked_mul(width).ok_or(table.start)?;
    let is_inside = add(entries_at, entries_bytes)? <= table.end;

    if !is_inside {
        return Err(table.start);
    } // End of if not is_inside.

    let limit: u64 = to_u64(structure_end);

    for index in 0..count {
        let entry_at: usize = add(entries_at, index.checked_mul(width).ok_or(table.start)?)?;
        let offset: u64 = if width == 4 {
            u64::from(u32_be(data, entry_at)?)
        } else {
            u64_be(data, entry_at)?
        }; // End of if width.
        let is_inside_structure = offset < limit;

        if !is_inside_structure {
            return Err(entry_at);
        } // End of if not is_inside_structure.
    } // End of for index.

    Ok(())
} // End of fn check_offset_table.
