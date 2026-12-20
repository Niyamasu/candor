//! Fuzz target: the rule loader must never panic, loop or allocate without bound, whatever
//! bytes it is given. Seeds live in `fuzz/corpus/rule_loader/` (copies of the files in
//! `/rules`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Rule files are UTF-8 TOML; other bytes are refused before parsing, like the real loader.
    if let Ok(text) = std::str::from_utf8(data) {
        // Errors are expected for malformed input; only a panic or a crash is a finding.
        let _result = candor_rules::load_rule_set(text);
    }
});
