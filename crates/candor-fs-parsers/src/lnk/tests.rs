//! Tests for the shortcut parser, with a builder that writes MS-SHLLINK bytes.
//!
//! The same fixtures are the fuzz seed corpus in `fuzz/corpus/lnk/`. The test
//! `seed_corpus_matches_the_fixtures` checks the committed seeds; set
//! `CANDOR_WRITE_LNK_CORPUS=1` to rewrite them from the builder (the only write any test here
//! makes, and only into the repository's own corpus folder).

use std::path::PathBuf;

use proptest::prelude::*;

use super::*;

/// Appends a little-endian `u32`.
fn push_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
} // End of fn push_u32.

/// Converts a test length to `u32`.
fn len_u32(length: usize) -> u32 {
    u32::try_from(length).unwrap()
} // End of fn len_u32.

/// NUL-terminated ANSI bytes.
fn ansi(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text.as_bytes().to_vec();

    bytes.push(0);
    bytes
} // End of fn ansi.

/// NUL-terminated UTF-16LE bytes.
fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
} // End of fn wide.

/// A `ShellLinkHeader` with `flags`.
fn header(flags: u32) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity(HEADER_SIZE);

    push_u32(&mut bytes, len_u32(HEADER_SIZE));
    bytes.extend_from_slice(&LINK_CLSID);
    push_u32(&mut bytes, flags);
    push_u32(&mut bytes, 0x20); // FileAttributes: archive.
    bytes.extend_from_slice(&[0_u8; 24]); // Creation, access and write times.
    push_u32(&mut bytes, 1234); // FileSize.
    bytes.extend_from_slice(&[0_u8; 20]); // Icon, show command, hot key, reserved.
    assert_eq!(bytes.len(), HEADER_SIZE);
    bytes
} // End of fn header.

/// A `VolumeID` with an empty label.
fn volume_id() -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();

    push_u32(&mut bytes, 0x14); // VolumeIDSize.
    push_u32(&mut bytes, 3); // DriveType: fixed.
    push_u32(&mut bytes, 0x1234_5678); // DriveSerialNumber.
    push_u32(&mut bytes, 0x10); // VolumeLabelOffset.
    push_u32(&mut bytes, 0); // Empty label and padding.
    bytes
} // End of fn volume_id.

/// A `LinkInfo` with a local base path; `unicode` adds the Unicode offsets and strings.
fn local_link_info(base: &str, suffix: &str, unicode: bool) -> Vec<u8> {
    let header_size: usize = if unicode { 0x24 } else { 0x1C };
    let volume: Vec<u8> = volume_id();
    let base_ansi: Vec<u8> = ansi(base);
    let suffix_ansi: Vec<u8> = ansi(suffix);
    let volume_offset: usize = header_size;
    let base_offset: usize = volume_offset + volume.len();
    let suffix_offset: usize = base_offset + base_ansi.len();
    let unicode_base_offset: usize = suffix_offset + suffix_ansi.len();
    let unicode_base: Vec<u8> = wide(base);
    let unicode_suffix_offset: usize = unicode_base_offset + unicode_base.len();
    let unicode_suffix: Vec<u8> = wide(suffix);
    let mut body: Vec<u8> = Vec::new();

    body.extend_from_slice(&volume);
    body.extend_from_slice(&base_ansi);
    body.extend_from_slice(&suffix_ansi);

    if unicode {
        body.extend_from_slice(&unicode_base);
        body.extend_from_slice(&unicode_suffix);
    }

    let mut bytes: Vec<u8> = Vec::new();

    push_u32(&mut bytes, len_u32(header_size + body.len()));
    push_u32(&mut bytes, len_u32(header_size));
    push_u32(&mut bytes, 0x1); // VolumeIDAndLocalBasePath.
    push_u32(&mut bytes, len_u32(volume_offset));
    push_u32(&mut bytes, len_u32(base_offset));
    push_u32(&mut bytes, 0); // No network link.
    push_u32(&mut bytes, len_u32(suffix_offset));

    if unicode {
        push_u32(&mut bytes, len_u32(unicode_base_offset));
        push_u32(&mut bytes, len_u32(unicode_suffix_offset));
    }

    bytes.extend_from_slice(&body);
    bytes
} // End of fn local_link_info.

/// A `LinkInfo` pointing at a network share.
fn network_link_info(share: &str, suffix: &str) -> Vec<u8> {
    let header_size: usize = 0x1C;
    let share_ansi: Vec<u8> = ansi(share);
    let mut network: Vec<u8> = Vec::new();

    push_u32(&mut network, len_u32(0x14 + share_ansi.len()));
    push_u32(&mut network, 0x2); // ValidNetType.
    push_u32(&mut network, 0x14); // NetNameOffset.
    push_u32(&mut network, 0); // DeviceNameOffset.
    push_u32(&mut network, 0x0002_0000); // NetworkProviderType: WNNC_NET_LANMAN.
    network.extend_from_slice(&share_ansi);

    let suffix_ansi: Vec<u8> = ansi(suffix);
    let network_offset: usize = header_size;
    let suffix_offset: usize = network_offset + network.len();
    let mut bytes: Vec<u8> = Vec::new();

    push_u32(
        &mut bytes,
        len_u32(header_size + network.len() + suffix_ansi.len()),
    );
    push_u32(&mut bytes, len_u32(header_size));
    push_u32(&mut bytes, 0x2); // CommonNetworkRelativeLinkAndPathSuffix.
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, len_u32(network_offset));
    push_u32(&mut bytes, len_u32(suffix_offset));
    bytes.extend_from_slice(&network);
    bytes.extend_from_slice(&suffix_ansi);
    bytes
} // End of fn network_link_info.

/// One counted `StringData` field.
fn string_field(text: &str, unicode: bool) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();

    if unicode {
        let units: Vec<u16> = text.encode_utf16().collect();

        bytes.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
        bytes.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
    } else {
        bytes.extend_from_slice(&u16::try_from(text.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(text.as_bytes());
    }

    bytes
} // End of fn string_field.

/// A shell item id list of `items` opaque bytes, terminated.
fn id_list(items: &[u8]) -> Vec<u8> {
    let mut list: Vec<u8> = Vec::new();
    let item_size: u16 = u16::try_from(items.len() + 2).unwrap();

    list.extend_from_slice(&item_size.to_le_bytes());
    list.extend_from_slice(items);
    list.extend_from_slice(&[0, 0]); // TerminalID.

    let mut bytes: Vec<u8> = u16::try_from(list.len()).unwrap().to_le_bytes().to_vec();

    bytes.extend_from_slice(&list);
    bytes
} // End of fn id_list.

/// A complete shortcut from its parts.
fn shortcut(
    flags: u32,
    id_items: Option<&[u8]>,
    link_info: Option<Vec<u8>>,
    strings: &[&str],
) -> Vec<u8> {
    let unicode = flags & LinkFlags::IS_UNICODE != 0;
    let mut bytes: Vec<u8> = header(flags);

    if let Some(items) = id_items {
        bytes.extend_from_slice(&id_list(items));
    }

    if let Some(info) = link_info {
        bytes.extend_from_slice(&info);
    }

    for text in strings {
        bytes.extend_from_slice(&string_field(text, unicode));
    }

    push_u32(&mut bytes, 0); // TerminalBlock.
    bytes
} // End of fn shortcut.

/// The named fixtures; they double as the fuzz seed corpus.
pub(super) fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let local_flags: u32 = LinkFlags::HAS_LINK_TARGET_ID_LIST
        | LinkFlags::HAS_LINK_INFO
        | LinkFlags::HAS_RELATIVE_PATH
        | LinkFlags::HAS_WORKING_DIR
        | LinkFlags::IS_UNICODE;
    let ansi_flags: u32 = LinkFlags::HAS_LINK_INFO | LinkFlags::HAS_NAME;
    let network_flags: u32 = LinkFlags::HAS_LINK_INFO | LinkFlags::IS_UNICODE;
    let relative_flags: u32 = LinkFlags::HAS_RELATIVE_PATH | LinkFlags::IS_UNICODE;
    let forced_flags: u32 =
        LinkFlags::HAS_LINK_INFO | LinkFlags::FORCE_NO_LINK_INFO | LinkFlags::HAS_RELATIVE_PATH;

    vec![
        (
            "local_unicode",
            shortcut(
                local_flags,
                Some(&[0x1F, 0x50, 0xE0, 0x4F]),
                Some(local_link_info("D:\\data\\report.txt", "", true)),
                &[".\\report.txt", "D:\\data"],
            ),
        ),
        (
            "local_ansi",
            shortcut(
                ansi_flags,
                None,
                Some(local_link_info("D:\\data\\", "missing.bin", false)),
                &["A shortcut"],
            ),
        ),
        (
            "network",
            shortcut(
                network_flags,
                None,
                Some(network_link_info("\\\\server\\share", "docs\\plan.docx")),
                &[],
            ),
        ),
        (
            "relative_only",
            shortcut(relative_flags, None, None, &["..\\sibling\\file.txt"]),
        ),
        (
            "id_list_only",
            shortcut(
                LinkFlags::HAS_LINK_TARGET_ID_LIST,
                Some(&[0x1F, 0x50, 0xE0, 0x4F, 0xD0, 0x20]),
                None,
                &[],
            ),
        ),
        (
            "force_no_link_info",
            shortcut(
                forced_flags,
                None,
                Some(local_link_info("D:\\ignored", "", false)),
                &["kept.txt"],
            ),
        ),
    ]
} // End of fn fixtures.

/// The fixture with `name`.
fn fixture(name: &str) -> Vec<u8> {
    fixtures()
        .into_iter()
        .find(|(fixture_name, _)| *fixture_name == name)
        .map(|(_, bytes)| bytes)
        .unwrap()
} // End of fn fixture.

#[test]
fn unicode_local_target_joins_base_and_suffix() {
    let link = parse(&fixture("local_unicode")).unwrap();
    let target = link.target().unwrap();

    assert_eq!(target.kind, TargetKind::Local);
    assert_eq!(target.path, "D:\\data\\report.txt");
    assert!(target.exact);
    assert_eq!(link.working_dir().unwrap().text, "D:\\data");
    assert_eq!(link.relative_path().unwrap().text, ".\\report.txt");
    assert_eq!(link.target_size(), 1234);
} // End of fn unicode_local_target_joins_base_and_suffix.

#[test]
fn ansi_local_target_does_not_double_the_separator() {
    let link = parse(&fixture("local_ansi")).unwrap();
    let target = link.target().unwrap();

    assert_eq!(target.path, "D:\\data\\missing.bin");
    assert_eq!(target.kind, TargetKind::Local);
} // End of fn ansi_local_target_does_not_double_the_separator.

#[test]
fn network_target_uses_the_share() {
    let target = parse(&fixture("network")).unwrap().target().unwrap();

    assert_eq!(target.kind, TargetKind::Network);
    assert_eq!(target.path, "\\\\server\\share\\docs\\plan.docx");
} // End of fn network_target_uses_the_share.

#[test]
fn relative_path_is_the_fallback() {
    let target = parse(&fixture("relative_only")).unwrap().target().unwrap();

    assert_eq!(target.kind, TargetKind::Relative);
    assert_eq!(target.path, "..\\sibling\\file.txt");
} // End of fn relative_path_is_the_fallback.

#[test]
fn id_list_only_links_have_no_target() {
    let link = parse(&fixture("id_list_only")).unwrap();

    assert_eq!(link.target(), None);
} // End of fn id_list_only_links_have_no_target.

#[test]
fn forced_off_link_info_is_ignored() {
    let target = parse(&fixture("force_no_link_info"))
        .unwrap()
        .target()
        .unwrap();

    assert_eq!(target.kind, TargetKind::Relative);
    assert_eq!(target.path, "kept.txt");
} // End of fn forced_off_link_info_is_ignored.

#[test]
fn non_ascii_ansi_paths_are_marked_inexact() {
    let flags: u32 = LinkFlags::HAS_LINK_INFO;
    let mut info: Vec<u8> = local_link_info("D:\\caf", "", false);
    // Replace the NUL after "caf" with 0xE9 and add a new terminator: "D:\café" in Latin-1.
    let base_end: usize = info.iter().rposition(|byte| *byte == b'f').unwrap() + 1;

    info.insert(base_end, 0xE9);

    let size: u32 = len_u32(info.len());

    info.splice(0..4, size.to_le_bytes());

    // The suffix offset moved by one byte.
    let suffix_offset: u32 = u32::from_le_bytes(info[0x18..0x1C].try_into().unwrap()) + 1;

    info.splice(0x18..0x1C, suffix_offset.to_le_bytes());

    let bytes: Vec<u8> = shortcut(flags, None, Some(info), &[]);
    let target = parse(&bytes).unwrap().target().unwrap();

    assert!(!target.exact);
    assert_eq!(target.path, "D:\\caf\u{e9}");
} // End of fn non_ascii_ansi_paths_are_marked_inexact.

#[test]
fn wrong_header_or_class_id_is_not_a_shortcut() {
    let mut bad_size: Vec<u8> = fixture("relative_only");
    let mut bad_clsid: Vec<u8> = fixture("relative_only");

    bad_size[0] = 0x4D;
    bad_clsid[4] = 0;

    assert_eq!(
        parse(&bad_size),
        Err(LnkError::NotAShortcut {
            field: "header size"
        })
    );
    assert_eq!(
        parse(&bad_clsid),
        Err(LnkError::NotAShortcut { field: "class id" })
    );
    assert!(matches!(parse(&[]), Err(LnkError::OutOfBounds { .. })));
} // End of fn wrong_header_or_class_id_is_not_a_shortcut.

#[test]
fn every_truncation_is_an_error_not_a_panic() {
    for (name, bytes) in fixtures() {
        for length in 0..bytes.len() {
            let truncated: &[u8] = &bytes[..length];
            let result = parse(truncated);
            // The terminal block and trailing fields may be cut without losing the target.
            let keeps_parsing = result.is_ok() && length + 4 >= bytes.len();

            assert!(result.is_err() || keeps_parsing, "{name} cut at {length}");
        }
    }
} // End of fn every_truncation_is_an_error_not_a_panic.

#[test]
fn oversized_input_is_refused() {
    let huge: Vec<u8> = vec![0; MAX_LNK_BYTES + 1];

    assert_eq!(
        parse(&huge),
        Err(LnkError::TooLarge {
            length: MAX_LNK_BYTES + 1
        })
    );
} // End of fn oversized_input_is_refused.

#[test]
fn link_info_offsets_pointing_outside_are_errors() {
    let mut info: Vec<u8> = local_link_info("D:\\x", "", true);

    info.splice(0x1C..0x20, 0xFFFF_u32.to_le_bytes());

    let bytes: Vec<u8> = shortcut(LinkFlags::HAS_LINK_INFO, None, Some(info), &[]);

    assert!(parse(&bytes).is_err());
} // End of fn link_info_offsets_pointing_outside_are_errors.

/// The seed corpus folder of the fuzz target.
fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/lnk")
} // End of fn corpus_dir.

#[test]
fn seed_corpus_matches_the_fixtures() {
    let should_write = std::env::var("CANDOR_WRITE_LNK_CORPUS").is_ok_and(|value| value == "1");

    for (name, bytes) in fixtures() {
        let path: PathBuf = corpus_dir().join(format!("{name}.lnk"));

        if should_write {
            std::fs::write(&path, &bytes).unwrap();
        }

        let committed: Vec<u8> = std::fs::read(&path).unwrap();

        assert_eq!(committed, bytes, "{name}.lnk differs from its fixture");
    }
} // End of fn seed_corpus_matches_the_fixtures.

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse(&data);
    }

    #[test]
    fn mutated_fixtures_never_panic(
        index in 0_usize..6,
        position in any::<prop::sample::Index>(),
        value in any::<u8>(),
    ) {
        let (_, mut bytes) = fixtures().swap_remove(index);
        let at: usize = position.index(bytes.len());

        bytes[at] = value;

        let _ = parse(&bytes);
    }
}
