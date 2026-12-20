//! Fuzz target: the NVMe health log parser must never panic or read out of bounds, whatever
//! bytes the IOCTL (or a hostile driver) returns. Seeds live in `fuzz/corpus/nvme_health_log/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Errors are expected for short input; only a panic or a crash is a finding.
    let _log = candor_fs_parsers::nvme_health::parse(data);
});
