//! Tests of the carving signatures and validators, with builders that write each format.
//!
//! The fixtures double as the fuzz seed corpora in `fuzz/corpus/carve_<format>/`; the test
//! `seed_corpus_matches_the_fixtures` checks the committed seeds. Set
//! `CANDOR_WRITE_CARVE_CORPUS=1` to rewrite them from the builders (the only write any test here
//! makes, and only into the repository's own corpus folders).

use std::ops::Range;
use std::path::PathBuf;

use proptest::prelude::*;

use super::*;

/// How a single flipped bit must change a fixture's result.
enum FlipRule {
    /// Every flip outside `unprotected` makes the file invalid (CRC formats).
    AllFail {
        /// Byte ranges no check covers.
        unprotected: Vec<Range<usize>>,
    },
    /// A flip at one of `positions` (structure fields) changes the result.
    StructureChanges {
        /// The structure bytes.
        positions: Vec<usize>,
    },
} // End of enum FlipRule.

/// One test file.
struct Fixture {
    /// Its format.
    format: CarveFormat,
    /// Its seed file name.
    name: &'static str,
    /// Its bytes (the whole structure, nothing after it).
    bytes: Vec<u8>,
    /// Every prefix shorter than this is truncated (a later prefix may be a whole revision).
    shortest_valid: usize,
    /// What a flipped bit must do.
    flips: FlipRule,
} // End of struct Fixture.

/// Converts a test length to `u16`.
fn len_u16(length: usize) -> u16 {
    u16::try_from(length).unwrap()
} // End of fn len_u16.

/// Converts a test length to `u32`.
fn len_u32(length: usize) -> u32 {
    u32::try_from(length).unwrap()
} // End of fn len_u32.

// ---------------------------------------------------------------- JPEG

/// Appends a marker segment and records its prefix and length bytes as structure (an SOS
/// length is left out: a longer or shorter scan header still ends inside the coded data).
fn jpeg_segment(out: &mut Vec<u8>, structure: &mut Vec<usize>, code: u8, payload: &[u8]) {
    let is_scan = code == 0xDA;

    structure.push(out.len());

    if !is_scan {
        structure.extend([out.len() + 2, out.len() + 3]);
    } // End of if not is_scan.

    out.extend([0xFF, code]);
    out.extend(len_u16(payload.len() + 2).to_be_bytes());
    out.extend_from_slice(payload);
} // End of fn jpeg_segment.

/// The JFIF APP0 payload.
fn jfif_payload() -> Vec<u8> {
    let mut payload: Vec<u8> = b"JFIF\0".to_vec();

    payload.extend([1, 1, 0, 0, 1, 0, 1, 0, 0]);
    payload
} // End of fn jfif_payload.

/// A DHT payload with 12 symbols.
fn huffman_payload(class_and_id: u8) -> Vec<u8> {
    let mut payload: Vec<u8> = vec![class_and_id, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];

    payload.extend(0..12_u8);
    payload
} // End of fn huffman_payload.

/// A baseline JPEG; with `two_scans`, a second DHT and scan follow the first (progressive
/// layout) and a fill byte precedes the second DHT.
fn jpeg(two_scans: bool) -> (Vec<u8>, Vec<usize>) {
    let mut out: Vec<u8> = vec![0xFF, 0xD8];
    let mut structure: Vec<usize> = vec![0, 1];
    let mut quantisation: Vec<u8> = vec![0];

    quantisation.extend([0x11; 64]);
    jpeg_segment(&mut out, &mut structure, 0xE0, &jfif_payload());
    jpeg_segment(&mut out, &mut structure, 0xDB, &quantisation);
    jpeg_segment(
        &mut out,
        &mut structure,
        0xC0,
        &[8, 0, 16, 0, 16, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1],
    );
    jpeg_segment(&mut out, &mut structure, 0xC4, &huffman_payload(0x00));
    jpeg_segment(
        &mut out,
        &mut structure,
        0xDA,
        &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 0x3F, 0],
    );
    out.extend([0x12, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD0, 0x78, 0x9A]);

    if two_scans {
        out.push(0xFF);
        jpeg_segment(&mut out, &mut structure, 0xC4, &huffman_payload(0x10));
        jpeg_segment(&mut out, &mut structure, 0xDA, &[1, 1, 0, 1, 5, 0]);
        out.extend([0x21, 0x43, 0xFF, 0x00, 0x65]);
    } // End of if two_scans.

    structure.extend([out.len(), out.len() + 1]);
    out.extend([0xFF, 0xD9]);
    (out, structure)
} // End of fn jpeg.

// ---------------------------------------------------------------- PNG

/// Appends a PNG chunk with its CRC.
fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    let mut covered: Vec<u8> = kind.to_vec();

    covered.extend_from_slice(data);
    out.extend(len_u32(data.len()).to_be_bytes());
    out.extend_from_slice(&covered);
    out.extend(crc32fast::hash(&covered).to_be_bytes());
} // End of fn png_chunk.

/// A 1x1 grey PNG, with a `tEXt` chunk when `with_text`.
fn png(with_text: bool) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

    png_chunk(&mut out, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);

    if with_text {
        png_chunk(&mut out, b"tEXt", b"Comment\0candor");
    } // End of if with_text.

    png_chunk(
        &mut out,
        b"IDAT",
        &[0x78, 0x9C, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01],
    );
    png_chunk(&mut out, b"IEND", &[]);
    out
} // End of fn png.

// ---------------------------------------------------------------- ZIP

/// One ZIP member to write.
struct ZipMember {
    /// Its name.
    name: &'static [u8],
    /// Its stored bytes (compressed or not).
    data: Vec<u8>,
    /// Compression method.
    method: u16,
    /// General-purpose flags.
    flags: u16,
    /// The CRC-32 recorded.
    crc: u32,
    /// The uncompressed size recorded.
    size: u32,
} // End of struct ZipMember.

impl ZipMember {
    /// A stored member.
    fn stored(name: &'static [u8], data: &[u8], flags: u16) -> Self {
        Self {
            name,
            data: data.to_vec(),
            method: 0,
            flags,
            crc: crc32fast::hash(data),
            size: len_u32(data.len()),
        }
    } // End of fn stored.
} // End of impl ZipMember.

/// The fields local and central headers share, from the version on.
fn zip_shared(member: &ZipMember, hide_sizes: bool) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let (crc, compressed, size): (u32, u32, u32) = if hide_sizes {
        (0, 0, 0)
    } else {
        (member.crc, len_u32(member.data.len()), member.size)
    }; // End of if hide_sizes.

    out.extend(20_u16.to_le_bytes());
    out.extend(member.flags.to_le_bytes());
    out.extend(member.method.to_le_bytes());
    out.extend(0x6000_u16.to_le_bytes());
    out.extend(0x5A21_u16.to_le_bytes());
    out.extend(crc.to_le_bytes());
    out.extend(compressed.to_le_bytes());
    out.extend(size.to_le_bytes());
    out.extend(len_u16(member.name.len()).to_le_bytes());
    out.extend(0_u16.to_le_bytes());
    out
} // End of fn zip_shared.

/// An archive of `members`; returns the bytes and the ranges no check covers.
fn zip(members: &[ZipMember]) -> (Vec<u8>, Vec<Range<usize>>) {
    let mut out: Vec<u8> = Vec::new();
    let mut local_offsets: Vec<usize> = Vec::new();
    let mut unprotected: Vec<Range<usize>> = Vec::new();

    for member in members {
        let has_descriptor = member.flags & 0x0008 != 0;
        let local_at: usize = out.len();
        let data_at: usize = local_at + 30 + member.name.len();

        local_offsets.push(local_at);
        out.extend(0x0403_4B50_u32.to_le_bytes());
        out.extend(zip_shared(member, has_descriptor));
        out.extend_from_slice(member.name);
        out.extend_from_slice(&member.data);

        if member.method != 0 {
            unprotected.push(data_at..out.len());
        } // End of if not stored.

        if has_descriptor {
            unprotected.extend([local_at + 14..local_at + 26, out.len()..out.len() + 16]);
            out.extend(0x0807_4B50_u32.to_le_bytes());
            out.extend(member.crc.to_le_bytes());
            out.extend(len_u32(member.data.len()).to_le_bytes());
            out.extend(member.size.to_le_bytes());
        } // End of if has_descriptor.
    } // End of for member.

    let directory_offset: usize = out.len();

    for (member, local_offset) in members.iter().zip(&local_offsets) {
        let entry_at: usize = out.len();

        unprotected.extend([entry_at + 4..entry_at + 6, entry_at + 36..entry_at + 42]);
        out.extend(0x0201_4B50_u32.to_le_bytes());
        out.extend(0x031E_u16.to_le_bytes());
        out.extend(zip_shared(member, false));
        out.extend([0; 10]);
        out.extend(len_u32(*local_offset).to_le_bytes());
        out.extend_from_slice(member.name);
    } // End of for member.

    let directory_size: usize = out.len() - directory_offset;
    let count: u16 = len_u16(members.len());

    out.extend([b'P', b'K', 5, 6, 0, 0, 0, 0]);
    out.extend(count.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend(len_u32(directory_size).to_le_bytes());
    out.extend(len_u32(directory_offset).to_le_bytes());
    out.extend(0_u16.to_le_bytes());
    (out, unprotected)
} // End of fn zip.

// ---------------------------------------------------------------- PDF

/// Appends `text` and records every byte of it as structure.
fn pdf_structure(out: &mut Vec<u8>, structure: &mut Vec<usize>, text: &str) {
    structure.extend(out.len()..out.len() + text.len());
    out.extend_from_slice(text.as_bytes());
} // End of fn pdf_structure.

/// Appends objects, a cross-reference table, a trailer and `%%EOF`; returns where `%%EOF` ends.
fn pdf_revision(
    out: &mut Vec<u8>,
    structure: &mut Vec<usize>,
    first_number: usize,
    objects: &[&str],
    with_free_head: bool,
) -> usize {
    let mut offsets: Vec<usize> = Vec::new();

    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(
            format!("{} 0 obj\n{body}\nendobj\n", first_number + index).as_bytes(),
        );
    } // End of for objects.

    let xref_at: usize = out.len();

    out.extend_from_slice(b"xref\n");

    if with_free_head {
        out.extend_from_slice(b"0 1\n0000000000 65535 f \n");
    } // End of if with_free_head.

    out.extend_from_slice(format!("{first_number} {}\n", objects.len()).as_bytes());

    for offset in offsets {
        pdf_structure(out, structure, &format!("{offset:010}"));
        out.extend_from_slice(b" 00000 n \n");
    } // End of for offset.

    out.extend_from_slice(b"trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n");
    pdf_structure(out, structure, &format!("{xref_at}"));
    out.push(b'\n');
    pdf_structure(out, structure, "%%EOF");

    let eof_end: usize = out.len();

    out.push(b'\n');
    eof_end
} // End of fn pdf_revision.

/// A PDF with one revision, or with an incremental update when `incremental`; returns the bytes,
/// the end of the first `%%EOF` and the structure bytes.
fn pdf(incremental: bool) -> (Vec<u8>, usize, Vec<usize>) {
    let mut out: Vec<u8> = b"%PDF-1.4\n".to_vec();
    let mut structure: Vec<usize> = Vec::new();
    let first_end: usize = pdf_revision(
        &mut out,
        &mut structure,
        1,
        &[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [] /Count 0 >>",
        ],
        true,
    );

    if incremental {
        // Only the last revision's structure counts once it checks out (see pdf.rs).
        structure.clear();
        pdf_revision(
            &mut out,
            &mut structure,
            3,
            &["<< /Producer (candor test) >>"],
            false,
        );
    } // End of if incremental.

    (out, first_end, structure)
} // End of fn pdf.

// ---------------------------------------------------------------- MP4

/// A box of `kind` around `body`.
fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = len_u32(body.len() + 8).to_be_bytes().to_vec();

    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out
} // End of fn mp4_box.

/// A `moov` whose one track's sample table holds `table` (an `stco` or `co64` box).
fn mp4_movie(table: &[u8], with_header: bool) -> Vec<u8> {
    let stbl: Vec<u8> = mp4_box(b"stbl", table);
    let minf: Vec<u8> = mp4_box(b"minf", &stbl);
    let mdia: Vec<u8> = mp4_box(b"mdia", &minf);
    let trak: Vec<u8> = mp4_box(b"trak", &mdia);
    let mut body: Vec<u8> = Vec::new();

    if with_header {
        body.extend(mp4_box(b"mvhd", &[0; 12]));
    } // End of if with_header.

    body.extend(trak);
    mp4_box(b"moov", &body)
} // End of fn mp4_movie.

/// A chunk-offset table of `kind` with `offsets` (4 or 8 bytes each).
fn mp4_offsets(kind: &[u8; 4], offsets: &[u64]) -> Vec<u8> {
    let mut body: Vec<u8> = vec![0, 0, 0, 0];

    body.extend(len_u32(offsets.len()).to_be_bytes());

    for offset in offsets {
        let is_wide = kind == b"co64";

        if is_wide {
            body.extend(offset.to_be_bytes());
        } else {
            body.extend(u32::try_from(*offset).unwrap().to_be_bytes());
        } // End of if is_wide.
    } // End of for offset.

    mp4_box(kind, &body)
} // End of fn mp4_offsets.

/// A faststart MP4 (`ftyp`, `moov`, `mdat`) or a camera MOV (`ftyp`, `wide`, `mdat`, `moov`
/// with 64-bit offsets); returns the bytes and the top-level size and `ftyp` type bytes.
fn mp4(camera: bool) -> (Vec<u8>, Vec<usize>) {
    let ftyp: Vec<u8> = if camera {
        mp4_box(b"ftyp", b"qt  \0\0\0\0qt  ")
    } else {
        mp4_box(b"ftyp", b"isom\0\0\x02\0isommp41")
    }; // End of if camera.
    let mdat: Vec<u8> = mp4_box(b"mdat", &[0x55; 32]);
    let mut parts: Vec<Vec<u8>> = vec![ftyp];

    if camera {
        let mdat_at: u64 = u64::try_from(parts[0].len() + 8).unwrap();
        let table: Vec<u8> = mp4_offsets(b"co64", &[mdat_at + 8, mdat_at + 24]);

        parts.extend([mp4_box(b"wide", &[]), mdat, mp4_movie(&table, false)]);
    } else {
        let movie_length: usize = mp4_movie(&mp4_offsets(b"stco", &[0, 0]), true).len();
        let mdat_at: u64 = u64::try_from(parts[0].len() + movie_length).unwrap();
        let table: Vec<u8> = mp4_offsets(b"stco", &[mdat_at + 8, mdat_at + 24]);

        parts.extend([mp4_movie(&table, true), mdat]);
    } // End of if camera.

    let mut out: Vec<u8> = Vec::new();
    let mut structure: Vec<usize> = Vec::new();

    for part in parts {
        structure.extend(out.len()..out.len() + 4);
        out.extend(part);
    } // End of for part.

    structure.extend(4..8);
    (out, structure)
} // End of fn mp4.

// ---------------------------------------------------------------- fixtures

/// Every fixture; they double as the fuzz seed corpora.
fn fixtures() -> Vec<Fixture> {
    let (baseline, baseline_structure) = jpeg(false);
    let (two_scans, two_scans_structure) = jpeg(true);
    let (stored, stored_unprotected) = zip(&[
        ZipMember::stored(b"a.txt", b"hello candor\n", 0),
        ZipMember::stored(b"dir/b.txt", b"second member", 0),
    ]);
    let (descriptor, descriptor_unprotected) = zip(&[
        ZipMember::stored(b"c.txt", b"written with a data descriptor", 0x0008),
        ZipMember {
            name: b"d.bin",
            data: vec![0x4B, 0x4C, 0x4A, 0x06, 0x00],
            method: 8,
            flags: 0,
            crc: 0x1234_5678,
            size: 1,
        },
    ]);
    let (single_pdf, single_eof, single_structure) = pdf(false);
    let (updated_pdf, updated_first_eof, updated_structure) = pdf(true);
    let (faststart, faststart_structure) = mp4(false);
    let (camera, camera_structure) = mp4(true);

    vec![
        structural(
            CarveFormat::Jpeg,
            "baseline.jpg",
            baseline,
            baseline_structure,
        ),
        structural(
            CarveFormat::Jpeg,
            "two_scans.jpg",
            two_scans,
            two_scans_structure,
        ),
        crc_checked(CarveFormat::Png, "gray.png", png(false), Vec::new()),
        crc_checked(CarveFormat::Png, "text.png", png(true), Vec::new()),
        crc_checked(CarveFormat::Zip, "stored.zip", stored, stored_unprotected),
        crc_checked(
            CarveFormat::Zip,
            "descriptor.zip",
            descriptor,
            descriptor_unprotected,
        ),
        Fixture {
            format: CarveFormat::Pdf,
            name: "single.pdf",
            bytes: single_pdf,
            shortest_valid: single_eof,
            flips: FlipRule::StructureChanges {
                positions: single_structure,
            },
        },
        Fixture {
            format: CarveFormat::Pdf,
            name: "incremental.pdf",
            bytes: updated_pdf,
            shortest_valid: updated_first_eof,
            flips: FlipRule::StructureChanges {
                positions: updated_structure,
            },
        },
        structural(
            CarveFormat::Mp4,
            "faststart.mp4",
            faststart,
            faststart_structure,
        ),
        structural(CarveFormat::Mp4, "camera.mov", camera, camera_structure),
    ]
} // End of fn fixtures.

/// A fixture whose structure bytes must change the result when flipped.
fn structural(
    format: CarveFormat,
    name: &'static str,
    bytes: Vec<u8>,
    positions: Vec<usize>,
) -> Fixture {
    Fixture {
        format,
        name,
        shortest_valid: bytes.len(),
        bytes,
        flips: FlipRule::StructureChanges { positions },
    }
} // End of fn structural.

/// A fixture where every flip outside `unprotected` must fail.
fn crc_checked(
    format: CarveFormat,
    name: &'static str,
    bytes: Vec<u8>,
    unprotected: Vec<Range<usize>>,
) -> Fixture {
    Fixture {
        format,
        name,
        shortest_valid: bytes.len(),
        bytes,
        flips: FlipRule::AllFail { unprotected },
    }
} // End of fn crc_checked.

/// The `Valid` result for `length` bytes.
fn valid(length: usize) -> StructureCheck {
    StructureCheck::Valid {
        length: length as u64,
    }
} // End of fn valid.

/// The `Invalid` result at `offset`.
fn invalid(offset: usize) -> StructureCheck {
    StructureCheck::Invalid {
        offset: offset as u64,
    }
} // End of fn invalid.

// ---------------------------------------------------------------- tests

#[test]
fn every_fixture_is_detected_and_valid() {
    for fixture in fixtures() {
        assert_eq!(
            detect(&fixture.bytes),
            Some(fixture.format),
            "{}",
            fixture.name
        );
        assert_eq!(
            validate(fixture.format, &fixture.bytes),
            valid(fixture.bytes.len()),
            "{}",
            fixture.name
        );
    }
}

#[test]
fn the_structure_ends_before_trailing_bytes() {
    for fixture in fixtures() {
        for filler in [0x00_u8, 0x5A, 0xFF] {
            let mut bytes: Vec<u8> = fixture.bytes.clone();

            bytes.extend(std::iter::repeat_n(filler, 4096));
            assert_eq!(
                validate(fixture.format, &bytes),
                valid(fixture.bytes.len()),
                "{} followed by {filler:#04x}",
                fixture.name
            );
        }
    }
}

#[test]
fn every_truncation_reports_the_cut() {
    for fixture in fixtures() {
        for cut in 0..fixture.shortest_valid {
            let prefix: &[u8] = &fixture.bytes[..cut];

            assert_eq!(
                validate(fixture.format, prefix),
                invalid(cut),
                "{} cut at {cut}",
                fixture.name
            );
        }
    }
}

#[test]
fn a_cut_after_a_complete_revision_keeps_that_revision() {
    let (bytes, first_end, _) = pdf(true);

    assert_eq!(
        validate(CarveFormat::Pdf, &bytes[..first_end]),
        valid(first_end)
    );
    assert_eq!(
        validate(CarveFormat::Pdf, &bytes[..bytes.len() - 10]),
        valid(first_end + 1)
    );
}

#[test]
fn a_single_flipped_bit_is_caught() {
    for fixture in fixtures() {
        let pristine: StructureCheck = validate(fixture.format, &fixture.bytes);

        for position in 0..fixture.bytes.len() {
            for bit in 0..8 {
                let mut bytes: Vec<u8> = fixture.bytes.clone();

                bytes[position] ^= 1 << bit;

                let result: StructureCheck = validate(fixture.format, &bytes);

                match &fixture.flips {
                    FlipRule::AllFail { unprotected } => {
                        let is_unprotected =
                            unprotected.iter().any(|range| range.contains(&position));

                        if !is_unprotected {
                            assert!(
                                matches!(result, StructureCheck::Invalid { .. }),
                                "{} bit {bit} of byte {position} gave {result:?}",
                                fixture.name
                            );
                        }
                    }
                    FlipRule::StructureChanges { positions } => {
                        if positions.contains(&position) {
                            assert_ne!(
                                result, pristine,
                                "{} bit {bit} of byte {position}",
                                fixture.name
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn signatures_follow_the_plan_table() {
    assert_eq!(
        detect(&[0xFF, 0xD8, 0xFF, 0xE1, 0, 0]),
        Some(CarveFormat::Jpeg)
    );
    assert_eq!(detect(&[0xFF, 0xD8, 0xFF, 0xFE]), Some(CarveFormat::Jpeg));
    assert_eq!(detect(&[0xFF, 0xD8, 0xFF, 0xDB]), None);
    assert_eq!(detect(&[0xFF, 0xD8, 0xFF]), None);
    assert_eq!(detect(b"PK\x03\x04"), Some(CarveFormat::Zip));
    assert_eq!(detect(b"PK\x05\x06"), None);
    assert_eq!(detect(b"%PDF-1.7"), Some(CarveFormat::Pdf));
    assert_eq!(detect(b"\0\0\0\x18ftypisom"), Some(CarveFormat::Mp4));
    assert_eq!(detect(b"\0\0\0\x18moov"), None);
    assert_eq!(detect(b"plain text"), None);
    assert_eq!(detect(&[]), None);
}

#[test]
fn a_bad_crc_is_reported_at_the_crc() {
    let mut bytes: Vec<u8> = png(false);
    let crc_at: usize = 8 + 8 + 13;

    bytes[crc_at + 3] ^= 0x01;
    assert_eq!(png::validate(&bytes), invalid(crc_at));
}

#[test]
fn a_stored_member_with_a_wrong_crc_fails_and_a_deflated_one_is_structure_only() {
    let mut wrong: ZipMember = ZipMember::stored(b"x.txt", b"data", 0);

    wrong.crc ^= 1;

    let (bytes, _) = zip(&[wrong]);

    assert_eq!(zip::validate(&bytes), invalid(30 + 5));

    let (deflated, _) = zip(&[ZipMember {
        name: b"y.bin",
        data: vec![1, 2, 3],
        method: 8,
        flags: 0,
        crc: 0xDEAD_BEEF,
        size: 99,
    }]);

    assert_eq!(zip::validate(&deflated), valid(deflated.len()));
}

#[test]
fn an_unlisted_compression_method_breaks_at_the_method_field() {
    let member = |method: u16| ZipMember {
        name: b"z.bin",
        data: vec![7, 8, 9],
        method,
        flags: 0,
        crc: 0,
        size: 3,
    };
    let (unlisted, _) = zip(&[member(0x1234)]);
    let (zstd, _) = zip(&[member(93)]);

    assert_eq!(zip::validate(&unlisted), invalid(8));
    assert_eq!(zip::validate(&zstd), valid(zstd.len()));
}

#[test]
fn an_end_of_image_before_any_scan_is_invalid() {
    let bytes: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xD9];

    assert_eq!(jpeg::validate(&bytes), invalid(6));
}

#[test]
fn a_size_zero_box_is_invalid() {
    let mut bytes: Vec<u8> = mp4_box(b"ftyp", b"isom\0\0\0\0");

    bytes.extend([0, 0, 0, 0]);
    bytes.extend(b"mdat");
    assert_eq!(mp4::validate(&bytes), invalid(16));
}

#[test]
fn input_is_capped_at_the_carve_limit() {
    let mut bytes: Vec<u8> = vec![0xFF, 0xD8];
    let payload: Vec<u8> = vec![0x41; 65_533];

    while bytes.len() <= MAX_CARVE_BYTES {
        bytes.extend([0xFF, 0xFE, 0xFF, 0xFF]);
        bytes.extend_from_slice(&payload);
    }

    assert_eq!(jpeg::validate(&bytes), invalid(MAX_CARVE_BYTES));
}

/// The corpus folder of `format`.
fn corpus_dir(format: CarveFormat) -> PathBuf {
    let folder: &str = match format {
        CarveFormat::Jpeg => "carve_jpeg",
        CarveFormat::Png => "carve_png",
        CarveFormat::Zip => "carve_zip",
        CarveFormat::Pdf => "carve_pdf",
        CarveFormat::Mp4 => "carve_mp4",
    };

    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(folder)
} // End of fn corpus_dir.

#[test]
fn seed_corpus_matches_the_fixtures() {
    let should_write = std::env::var("CANDOR_WRITE_CARVE_CORPUS").is_ok_and(|value| value == "1");

    for fixture in fixtures() {
        let folder: PathBuf = corpus_dir(fixture.format);
        let path: PathBuf = folder.join(fixture.name);

        if should_write {
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(&path, &fixture.bytes).unwrap();
        }

        let committed: Vec<u8> = std::fs::read(&path).unwrap();

        assert_eq!(
            committed, fixture.bytes,
            "{} differs from its fixture",
            fixture.name
        );
    }
}

/// Every format, for property tests.
const FORMATS: [CarveFormat; 5] = [
    CarveFormat::Jpeg,
    CarveFormat::Png,
    CarveFormat::Zip,
    CarveFormat::Pdf,
    CarveFormat::Mp4,
];

/// A result never claims more bytes than it was given.
fn assert_within(result: StructureCheck, length: usize) {
    let end: u64 = match result {
        StructureCheck::Valid { length } => length,
        StructureCheck::Invalid { offset } => offset,
    };

    assert!(end <= length as u64, "{result:?} past {length}");
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _detected: Option<CarveFormat> = detect(&data);

        for format in FORMATS {
            assert_within(validate(format, &data), data.len());
        }
    }

    #[test]
    fn signed_arbitrary_bytes_never_panic(
        format_index in 0_usize..5,
        tail in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let heads: [&[u8]; 5] = [
            &[0xFF, 0xD8, 0xFF, 0xE0],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
            b"PK\x03\x04",
            b"%PDF-",
            b"\0\0\0\x10ftyp",
        ];
        let mut data: Vec<u8> = heads[format_index].to_vec();

        data.extend(tail);
        assert_within(validate(FORMATS[format_index], &data), data.len());
    }

    #[test]
    fn mutated_fixtures_never_panic(
        index in 0_usize..10,
        position in any::<prop::sample::Index>(),
        value in any::<u8>(),
    ) {
        let mut fixture: Fixture = fixtures().swap_remove(index);
        let at: usize = position.index(fixture.bytes.len());

        fixture.bytes[at] = value;
        assert_within(validate(fixture.format, &fixture.bytes), fixture.bytes.len());
    }
}
