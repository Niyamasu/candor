//! Fuzz target: the ATA S.M.A.R.T. table parser must never panic. The input is split in two
//! halves, the attribute sector and the threshold sector, so the join by id is fuzzed too.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let middle: usize = data.len() / 2;
    let (attributes, thresholds) = data.split_at(middle);

    // Errors are expected for short sectors; only a panic or a crash is a finding.
    let _with = candor_fs_parsers::ata_smart::parse_attributes(attributes, Some(thresholds));
    let _without = candor_fs_parsers::ata_smart::parse_attributes(data, None);
});
