//! Fuzz target: the `BATTERY_INFORMATION` parser and its capacity helpers must never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(information) = candor_fs_parsers::battery::parse_information(data) {
        let _relative = information.has_relative_capacity();
        let _usable = information.has_usable_capacities();
    }
});
