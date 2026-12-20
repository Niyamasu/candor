//! Fuzz target: `candor_fs_parsers::exfat::boot::parse_boot_sector` must never panic or read out of bounds on
//! untrusted disk bytes. Seeds live in `fuzz/corpus/exfat_boot_sector/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Errors are expected for malformed input; only a panic or a crash is a finding.
    let _result = candor_fs_parsers::exfat::boot::parse_boot_sector(data);
});
