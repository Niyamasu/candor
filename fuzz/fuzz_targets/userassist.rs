//! Fuzz target: UserAssist value data and ROT13 names must never panic; ROT13 must stay its
//! own inverse on any UTF-16 units.

#![no_main]

use candor_fs_parsers::userassist::{parse_value, rot13};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _record = parse_value(data);
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();

    assert_eq!(rot13(&rot13(&units)), units);
});
