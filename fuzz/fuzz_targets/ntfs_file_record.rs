//! Fuzz target: `candor_fs_parsers::ntfs::record::parse_file_record` must never panic or read out of bounds on
//! untrusted disk bytes. Seeds live in `fuzz/corpus/ntfs_file_record/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Errors are expected for malformed input; only a panic or a crash is a finding.
    let _result = candor_fs_parsers::ntfs::record::parse_file_record(data, 0);
});
