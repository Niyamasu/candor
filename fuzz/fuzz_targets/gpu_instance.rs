//! Fuzzes the PDH GPU counter instance-name parsers: any input must be parsed or rejected,
//! never panic, and a parsed engine name must agree with its adapter prefix.

#![no_main]
#![forbid(unsafe_code)]

use candor_core::resources::gpu_instance::{parse_engine_instance, parse_memory_instance};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let engine = parse_engine_instance(text);
        let memory = parse_memory_instance(text);

        // A full engine name has text after the adapter part, so both cannot succeed.
        assert!(!(engine.is_ok() && memory.is_ok()));

        if let Ok(parsed) = engine {
            let engine_suffix = format!("_eng_{}_engtype_{}", parsed.engine, parsed.engine_type);
            let adapter_text = text.strip_suffix(engine_suffix.as_str());

            if let Some(adapter_text) = adapter_text {
                assert_eq!(parse_memory_instance(adapter_text), Ok(parsed.adapter));
            }
        }
    }
});
