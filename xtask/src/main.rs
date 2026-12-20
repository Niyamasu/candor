//! Developer tasks for the Candor workspace, run as `cargo xtask <command>`.
//!
//! - `ci`: every quality gate (format, lints, structural checks, tests, docs, dependency
//!   policy, frontend), in that order, stopping at the first failure; the structural checks
//!   include the offline-GUI cargo-tree check of Phase 5.
//! - `fuzz [--seconds N]`: runs every fuzz target in a Linux container (cargo-fuzz does not
//!   support Windows), N seconds each (default 60).
//! - `recovery-metrics [--out DIR]`: measures recovery on the test images and writes
//!   `recovery-metrics.json` (default: the cargo target folder).
//! - `images [--out DIR] [--fs ...]`: builds the Windows-made recovery images; admin only,
//!   for the elevated CI job (needs `CANDOR_ELEVATED_IMAGES=1`), never on a developer's PC.
//! - `release [--out DIR]`: installer, portable zip, SHA-256 list and license report.

#![forbid(unsafe_code)]

mod budget;
mod checks;
mod ci;
mod fuzz;
mod images;
mod policy;
mod release;
mod run;

use std::process::ExitCode;

use run::XtaskError;

/// The usage text printed for `help` and unknown commands.
const USAGE: &str = "usage: cargo xtask <ci | fuzz [--seconds N] | recovery-metrics [--out DIR] | images ... | release [--out DIR]>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    } // End of match dispatch.
} // End of fn main.

/// Runs the command named by the first argument.
fn dispatch(args: &[String]) -> Result<(), XtaskError> {
    let Some((command, rest)) = args.split_first() else {
        return Err(XtaskError::Usage(USAGE.to_owned()));
    }; // End of let-else command.

    match command.as_str() {
        "ci" => ci::run(rest),
        "fuzz" => fuzz::run(rest),
        "budget" => budget::run(rest),
        "recovery-metrics" => ci::recovery_metrics(rest),
        "images" => images::run(rest),
        "release" => release::run(rest),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(XtaskError::Usage(format!(
            "unknown command {other:?}; {USAGE}"
        ))),
    } // End of match command.
} // End of fn dispatch.
