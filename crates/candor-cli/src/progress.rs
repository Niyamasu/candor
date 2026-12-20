//! Progress lines for standard error.
//!
//! The core reports through a [`candor_os::ChannelProgress`] that never blocks it; a printer
//! thread reads the channel and writes one line per event. On a terminal the line is
//! rewritten in place; otherwise each event gets its own line.

use std::io::Write;
use std::sync::mpsc::Receiver;

use candor_os::{ProgressEvent, ProgressStage};

use crate::error::CliError;
use crate::i18n::Localizer;
use crate::scan_text::say;
use crate::units::{format_bytes, format_count, shorten_start};

/// The longest current path shown, in characters.
const MAX_PATH_CHARS: usize = 60;
/// Moves to the start of the line and, after the text, clears the rest of it.
const REWRITE_PREFIX: &str = "\r";
/// ANSI "erase to end of line".
const CLEAR_TO_END: &str = "\x1b[K";

/// How progress lines are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineMode {
    /// Rewrite one line in place (a terminal).
    InPlace,
    /// One line per event (a file or a pipe).
    Appended,
} // End of enum LineMode.

/// The progress line for one event; `None` for the final event.
///
/// # Errors
///
/// [`CliError::I18n`] when a message cannot be rendered.
pub fn progress_line(
    event: &ProgressEvent,
    localizer: &Localizer,
) -> Result<Option<String>, CliError> {
    let done: String = done_text(event);
    let size: String = format_bytes(event.bytes);
    let current: String = event
        .current
        .as_deref()
        .map(|path| shorten_start(&path.display().to_string(), MAX_PATH_CHARS))
        .unwrap_or_default();
    let id: Option<&'static str> = match event.stage {
        ProgressStage::Scanning => Some("cli-progress-scanning"),
        ProgressStage::Hashing => Some("cli-progress-hashing"),
        ProgressStage::CheckingShortcuts => Some("cli-progress-shortcuts"),
        ProgressStage::Sampling => Some("cli-progress-sampling"),
        // Finished, and stages a later core adds, print nothing.
        _ => None,
    }; // End of match stage.

    id.map(|id| {
        say(
            localizer,
            id,
            &[("done", done), ("size", size), ("path", current)],
        )
    })
    .transpose()
} // End of fn progress_line.

/// `done` or `done / total`.
fn done_text(event: &ProgressEvent) -> String {
    match event.total {
        Some(total) => format!("{} / {}", format_count(event.done), format_count(total)),
        None => format_count(event.done),
    } // End of match total.
} // End of fn done_text.

/// Writes a line for every event until the sending side is dropped.
///
/// # Errors
///
/// [`CliError::Output`] when writing fails; [`CliError::I18n`] when a message cannot be
/// rendered.
pub fn print_progress(
    events: &Receiver<ProgressEvent>,
    localizer: &Localizer,
    out: &mut dyn Write,
    mode: LineMode,
) -> Result<(), CliError> {
    let mut wrote_in_place = false;

    for event in events {
        let Some(line) = progress_line(&event, localizer)? else {
            continue;
        }; // End of let-else line.

        match mode {
            LineMode::InPlace => {
                write!(out, "{REWRITE_PREFIX}{line}{CLEAR_TO_END}")?;
                wrote_in_place = true;
            }
            LineMode::Appended => writeln!(out, "{line}")?,
        } // End of match mode.

        out.flush()?;
    } // End of for event.

    if wrote_in_place {
        write!(out, "{REWRITE_PREFIX}{CLEAR_TO_END}")?;
        out.flush()?;
    } // End of if wrote_in_place.

    Ok(())
} // End of fn print_progress.

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::mpsc::sync_channel;

    fn event(stage: ProgressStage, total: Option<u64>) -> ProgressEvent {
        ProgressEvent {
            stage,
            done: 1234,
            total,
            bytes: 2048,
            current: Some(PathBuf::from("X:\\data\\folder")),
        }
    } // End of fn event.

    #[test]
    fn every_stage_but_finished_has_a_line() {
        let localizer = Localizer::en_us().unwrap();

        let scanning = progress_line(&event(ProgressStage::Scanning, None), &localizer).unwrap();
        let hashing =
            progress_line(&event(ProgressStage::Hashing, Some(5000)), &localizer).unwrap();
        let finished = progress_line(&event(ProgressStage::Finished, None), &localizer).unwrap();

        assert!(scanning.unwrap().contains("1,234"));
        assert!(hashing.unwrap().contains("1,234 / 5,000"));
        assert!(finished.is_none());
    } // End of fn every_stage_but_finished_has_a_line.

    #[test]
    fn appended_mode_writes_one_line_per_event() {
        let localizer = Localizer::en_us().unwrap();
        let (sender, receiver) = sync_channel(4);
        let mut out: Vec<u8> = Vec::new();

        sender.send(event(ProgressStage::Scanning, None)).unwrap();
        sender.send(event(ProgressStage::Finished, None)).unwrap();
        drop(sender);
        print_progress(&receiver, &localizer, &mut out, LineMode::Appended).unwrap();

        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains('\r'));
    } // End of fn appended_mode_writes_one_line_per_event.
} // End of mod tests.
