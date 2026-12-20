//! Fuzz target: `candor_fs_parsers::fat::dir_entry::parse_directory` must never panic or read out of bounds on
//! untrusted disk bytes. Seeds live in `fuzz/corpus/fat_dir_entry/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Errors are expected for malformed input; only a panic or a crash is a finding.
    let _result = candor_fs_parsers::fat::dir_entry::parse_directory(data);
});
