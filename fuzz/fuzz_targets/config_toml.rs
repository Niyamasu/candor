//! Fuzz target: `config.toml` parsing must never panic, loop or allocate without bound on any
//! UTF-8 text, and a configuration that parses must encode and parse back to itself (so a
//! save never turns a valid file into one the next start refuses).

#![no_main]

use candor_core::config::{config_to_toml, parse_config};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // config.toml is UTF-8 TOML; other bytes are refused before parsing, like the real loader.
    if let Ok(text) = std::str::from_utf8(data) {
        // Errors are expected for malformed input; only a panic or a crash is a finding.
        if let Ok(config) = parse_config(text) {
            let encoded = config_to_toml(&config);

            assert!(encoded.is_ok(), "a parsed configuration failed to encode");

            if let Ok(encoded) = encoded {
                assert_eq!(parse_config(&encoded), Ok(config));
            }
        }
    }
});
