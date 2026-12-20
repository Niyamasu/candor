//! `candor-elevated.exe`: the thin entry point of the one-shot elevated helper (see the
//! library crate). It is started only by Candor, through UAC, with `--pipe <name>`.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::process::ExitCode;

use candor_elevated::HelperExit;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let exit: HelperExit = run(&args);

    ExitCode::from(exit.code())
} // End of fn main.

/// Runs the helper (Windows only).
#[cfg(windows)]
fn run(args: &[OsString]) -> HelperExit {
    candor_elevated::session::run(args)
} // End of fn run.

/// Elsewhere there is no elevation helper: print the usage text and stop.
#[cfg(not(windows))]
fn run(_args: &[OsString]) -> HelperExit {
    let usage = candor_os::ToMessage::to_message(&candor_elevated::ArgsError::Usage);

    match candor_elevated::render(&usage) {
        Ok(text) => eprintln!("{text}"),
        Err(diagnostic) => eprintln!("{diagnostic}"),
    } // End of match render.

    HelperExit::Usage
} // End of fn run.
