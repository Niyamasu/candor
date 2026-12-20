//! `candor-gui.exe`: starts the Candor window (manifest level `asInvoker`; nothing here needs
//! admin).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    match candor_gui::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            // A windowed program has no console: the rendered reason goes to the start log in
            // the data folder. When even that fails there is nowhere left to report it, so the
            // exit code is the only signal.
            let _logged: std::io::Result<std::path::PathBuf> =
                candor_gui::write_start_log(&failure);

            ExitCode::FAILURE
        }
    } // End of match run.
} // End of fn main.
