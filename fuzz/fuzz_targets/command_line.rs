//! Fuzz target: the `UninstallString` / Run command splitter must never panic on any UTF-16
//! units (unpaired surrogates, unterminated quotes, odd `msiexec` switches), and a program it
//! returns must be non-empty.

#![no_main]

use candor_fs_parsers::command_line::{ParsedCommand, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();

    if let Ok(ParsedCommand::Program(split)) = parse(&units) {
        assert!(!split.program.is_empty());
    }
});
