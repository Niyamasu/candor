//! PDF (ISO 32000; the specification was not opened, so the checks are deliberately narrow):
//! `%PDF-` at the start, then a `%%EOF` whose preceding `startxref` offset lands on a
//! cross-reference table or on an object header (`N G obj`, a cross-reference stream). Every
//! in-use entry of a cross-reference table must land on `N G obj` within a short, bounded
//! window. Cross-reference streams are compressed, so their entries are not checked.
//!
//! The file ends after the last such `%%EOF` (and its end-of-line) before the next `%PDF-`
//! header, so incremental updates are kept. An update that lies beyond the bytes given is not
//! seen. Once a later revision checks out, an earlier revision's table is not required to
//! (linearized files carry a placeholder `startxref 0` before their first `%%EOF`), so damage
//! inside an earlier revision is not reported. There is no checksum: a flipped bit inside an
//! object's content cannot be detected.

use crate::carve::{Step, StructureCheck, add, capped, conclude, find, take};

/// The file header.
const HEADER: &[u8] = b"%PDF-";
/// The end-of-file marker.
const EOF_MARKER: &[u8] = b"%%EOF";
/// The keyword before the cross-reference offset.
const STARTXREF: &[u8] = b"startxref";
/// The keyword that starts a cross-reference table.
const XREF: &[u8] = b"xref";
/// The keyword after a cross-reference table.
const TRAILER: &[u8] = b"trailer";
/// The keyword of an object header.
const OBJ: &[u8] = b"obj";
/// How far before `%%EOF` the `startxref` keyword is looked for.
const STARTXREF_WINDOW: usize = 128;
/// How many bytes an object header (`N G obj`) may span.
const OBJECT_HEADER_WINDOW: usize = 32;
/// The size of one cross-reference table entry.
const XREF_ENTRY_BYTES: usize = 20;
/// The most digits a number may have (a `u64` holds 19 decimal digits).
const MAX_DIGITS: usize = 19;
/// The most cross-reference entries checked in one validation (bounds the work on hostile
/// input with many `%%EOF` markers sharing one large table).
const MAX_ENTRIES_CHECKED: usize = 1 << 20;

/// True when `header` starts with `%PDF-`.
#[must_use]
pub(crate) fn starts(header: &[u8]) -> bool {
    header.starts_with(HEADER)
} // End of fn starts.

/// Checks `bytes` against the format's structure; `Valid { length }` ends after the last
/// confirmed `%%EOF` and its end-of-line.
#[must_use]
pub fn validate(bytes: &[u8]) -> StructureCheck {
    let data: &[u8] = capped(bytes);

    conclude(walk(data), data)
} // End of fn validate.

/// Finds the last `%%EOF` whose cross-reference checks out.
fn walk(data: &[u8]) -> Step<usize> {
    let header: &[u8] = take(data, 0, HEADER.len())?;
    let is_pdf = header == HEADER;

    if !is_pdf {
        return Err(0);
    } // End of if not is_pdf.

    let limit: usize = find(data, HEADER, 1).unwrap_or(data.len());
    let document: &[u8] = data.get(..limit).unwrap_or(data);
    let mut budget: usize = MAX_ENTRIES_CHECKED;
    let mut end: Option<usize> = None;
    let mut from: usize = 0;

    while let Some(eof_at) = find(document, EOF_MARKER, from) {
        let marker_end: usize = add(eof_at, EOF_MARKER.len())?;

        if is_revision_end(document, eof_at, &mut budget) {
            end = Some(after_end_of_line(document, marker_end));
        } // End of if is_revision_end.

        from = marker_end;
    } // End of while let eof_at.

    end.ok_or(limit)
} // End of fn walk.

/// True when the `startxref` before the `%%EOF` at `eof_at` points at a cross-reference that
/// checks out.
fn is_revision_end(document: &[u8], eof_at: usize, budget: &mut usize) -> bool {
    let window_start: usize = eof_at.saturating_sub(STARTXREF_WINDOW);
    let window: &[u8] = document.get(window_start..eof_at).unwrap_or_default();
    let Some(keyword_at) = window
        .windows(STARTXREF.len())
        .rposition(|candidate| candidate == STARTXREF)
    else {
        return false;
    }; // End of let-else keyword_at.
    let number_at: usize = skip_whitespace(
        document,
        window_start
            .saturating_add(keyword_at)
            .saturating_add(STARTXREF.len()),
    );
    let Some((offset, number_end)) = read_number(document, number_at) else {
        return false;
    }; // End of let-else offset.
    let is_followed_by_eof = skip_whitespace(document, number_end) == eof_at;
    let target: Option<usize> = usize::try_from(offset).ok().filter(|at| *at < eof_at);

    match target {
        Some(xref_at) if is_followed_by_eof => {
            is_cross_reference(document, xref_at, eof_at, budget)
        }
        Some(_) | None => false,
    } // End of match target.
} // End of fn is_revision_end.

/// True when `at` starts a cross-reference table whose entries check out, or an object header
/// (a cross-reference stream).
fn is_cross_reference(document: &[u8], at: usize, limit: usize, budget: &mut usize) -> bool {
    let is_table = document
        .get(at..)
        .is_some_and(|rest| rest.starts_with(XREF));

    if is_table {
        check_table(document, at.saturating_add(XREF.len()), limit, budget).is_some()
    } else {
        is_object_header(document, at)
    } // End of if is_table.
} // End of fn is_cross_reference.

/// Checks every subsection of the table whose body starts at `at`, up to `trailer`.
fn check_table(document: &[u8], at: usize, limit: usize, budget: &mut usize) -> Option<()> {
    let mut position: usize = at;

    loop {
        position = skip_whitespace(document, position);

        let is_trailer = document
            .get(position..)
            .is_some_and(|rest| rest.starts_with(TRAILER));

        if is_trailer {
            return Some(());
        } // End of if is_trailer.

        let (_first, first_end): (u64, usize) = read_number(document, position)?;
        let count_at: usize = skip_whitespace(document, first_end);
        let (count, count_end): (u64, usize) = read_number(document, count_at)?;

        position = skip_whitespace(document, count_end);

        for _ in 0..count {
            check_entry(document, position, limit, budget)?;
            position = position.checked_add(XREF_ENTRY_BYTES)?;
        } // End of for entries.
    } // End of loop subsections.
} // End of fn check_table.

/// Checks one 20-byte entry (`oooooooooo ggggg n` and a two-byte end of line).
fn check_entry(document: &[u8], at: usize, limit: usize, budget: &mut usize) -> Option<()> {
    *budget = budget.checked_sub(1)?;

    let entry: &[u8] = document.get(at..at.checked_add(XREF_ENTRY_BYTES)?)?;
    let offset_digits: &[u8] = entry.get(..10)?;
    let generation_digits: &[u8] = entry.get(11..16)?;
    let separators: (u8, u8) = (*entry.get(10)?, *entry.get(16)?);
    let kind: u8 = *entry.get(17)?;
    let end_of_line: &[u8] = entry.get(18..20)?;
    let is_well_formed = offset_digits.iter().all(u8::is_ascii_digit)
        && generation_digits.iter().all(u8::is_ascii_digit)
        && separators == (b' ', b' ')
        && matches!(end_of_line, b" \r" | b" \n" | b"\r\n");
    let is_in_use = kind == b'n';
    let is_free = kind == b'f';

    if !is_well_formed || !(is_in_use || is_free) {
        return None;
    } // End of if not is_well_formed.

    if is_in_use {
        let (offset, _): (u64, usize) = read_number(offset_digits, 0)?;
        let object_at: usize = usize::try_from(offset).ok().filter(|at| *at < limit)?;

        is_object_header(document, object_at).then_some(())
    } else {
        Some(())
    } // End of if is_in_use.
} // End of fn check_entry.

/// True when `N G obj` starts at `at` (within [`OBJECT_HEADER_WINDOW`] bytes).
fn is_object_header(document: &[u8], at: usize) -> bool {
    let window_end: usize = at.saturating_add(OBJECT_HEADER_WINDOW).min(document.len());
    let window: &[u8] = document.get(at..window_end).unwrap_or_default();

    object_header_end(window).is_some()
} // End of fn is_object_header.

/// The end of `N G obj` at the start of `window`.
fn object_header_end(window: &[u8]) -> Option<usize> {
    let (_number, number_end): (u64, usize) = read_number(window, 0)?;
    let generation_at: usize = skip_whitespace(window, number_end);
    let (_generation, generation_end): (u64, usize) = read_number(window, generation_at)?;
    let keyword_at: usize = skip_whitespace(window, generation_end);
    let has_gaps = generation_at > number_end && keyword_at > generation_end;
    let has_keyword = window
        .get(keyword_at..)
        .is_some_and(|rest| rest.starts_with(OBJ));

    (has_gaps && has_keyword).then_some(keyword_at.saturating_add(OBJ.len()))
} // End of fn object_header_end.

/// The decimal number at `at` and the position after it (1 to [`MAX_DIGITS`] digits).
fn read_number(data: &[u8], at: usize) -> Option<(u64, usize)> {
    let rest: &[u8] = data.get(at..)?;
    let digit_count: usize = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let is_sized = (1..=MAX_DIGITS).contains(&digit_count);

    if !is_sized {
        return None;
    } // End of if not is_sized.

    let value: u64 = rest
        .get(..digit_count)?
        .iter()
        .try_fold(0_u64, |total, digit| {
            total
                .checked_mul(10)?
                .checked_add(u64::from(digit.checked_sub(b'0')?))
        })?;

    Some((value, at.checked_add(digit_count)?))
} // End of fn read_number.

/// The first position at or after `at` that is not PDF white space.
fn skip_whitespace(data: &[u8], at: usize) -> usize {
    let rest: &[u8] = data.get(at..).unwrap_or_default();
    let count: usize = rest.iter().take_while(|byte| is_whitespace(**byte)).count();

    at.saturating_add(count)
} // End of fn skip_whitespace.

/// True for the six PDF white-space characters.
fn is_whitespace(byte: u8) -> bool {
    matches!(byte, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
} // End of fn is_whitespace.

/// `at` moved past one end of line (CR LF, CR or LF), if one is there.
fn after_end_of_line(document: &[u8], at: usize) -> usize {
    let rest: &[u8] = document.get(at..).unwrap_or_default();
    let eol_length: usize = if rest.starts_with(b"\r\n") {
        2
    } else if rest.starts_with(b"\r") || rest.starts_with(b"\n") {
        1
    } else {
        0
    }; // End of if rest starts with CR LF.

    at.saturating_add(eol_length)
} // End of fn after_end_of_line.
