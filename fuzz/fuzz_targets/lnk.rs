//! Fuzz target: the `.lnk` shortcut parser must never panic, loop or read out of bounds,
//! whatever bytes it is given. Seeds live in `fuzz/corpus/lnk/` (written by the parser's
//! fixture builder; see `candor-fs-parsers/src/lnk/tests.rs`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Errors are expected for malformed input; only a panic or a crash is a finding.
    if let Ok(link) = candor_fs_parsers::lnk::parse(data) {
        // Building the target exercises the joining and decoding paths too.
        let _target = link.target();
    }
});
