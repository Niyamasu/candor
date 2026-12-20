//! Fuzz target: the `StartupApproved` decoder must never panic, and a value it calls known
//! must be exactly 12 bytes (anything else is `Unknown`, which Candor refuses to change).

#![no_main]

use candor_fs_parsers::startup_approved::{APPROVED_LEN, ApprovedState, decode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let state: ApprovedState = decode(data);
    let is_known = state != ApprovedState::Unknown;

    assert!(!is_known || data.len() == APPROVED_LEN);
});
