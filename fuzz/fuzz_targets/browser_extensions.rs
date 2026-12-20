//! Fuzz target: the Chromium and Firefox extension extractors must never panic on any bytes
//! (invalid UTF-8, invalid JSON, deep nesting, wrong-typed fields).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Errors are expected for malformed JSON; only a panic or a crash is a finding.
    let _chromium = candor_fs_parsers::browser_ext::chromium_extensions(data);
    let _firefox = candor_fs_parsers::browser_ext::firefox_extensions(data);
});
