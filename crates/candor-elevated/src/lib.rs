//! The one-shot elevated helper (`candor-elevated.exe`).
//!
//! Candor starts it through UAC (`ShellExecuteExW`, verb `runas`) only for one named operation
//! that needs administrator rights, after showing the operation and its reason. It takes one
//! argument pair, `--pipe <name>`, connects to that private pipe (accepting only its parent as
//! the server), reads one size-limited request, re-checks every guard itself (catalogue,
//! handler table, exclusion list reloaded from disk, protected-path policy, file key by
//! handle), performs that one operation, writes one response and exits. Without a request it
//! does nothing. All Win32 code lives in `candor-os-windows`; this crate has no unsafe code.

#![forbid(unsafe_code)]

use std::ffi::OsString;

use candor_os::{Message, MessageArg, ToMessage};
use fluent_bundle::{FluentArgs, FluentBundle, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;

#[cfg(windows)]
pub mod blocks;
#[cfg(windows)]
pub mod mft_serve;
#[cfg(windows)]
pub mod session;
#[cfg(windows)]
pub mod shadow;
#[cfg(windows)]
pub mod streams;
pub mod watch;

/// The helper's own messages.
const ELEVATED_FTL: &str = include_str!("../../../i18n/en-US/elevated.ftl");

/// The shared error messages (`error-os`).
const ERROR_FTL: &str = include_str!("../../../i18n/en-US/error.ftl");

/// The switch that names the pipe.
pub const PIPE_SWITCH: &str = "--pipe";

/// How the helper ended; [`HelperExit::code`] is the process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HelperExit {
    /// A response was sent (the operation's own outcome is inside it).
    Answered,
    /// The pipe server was not the expected process; nothing was read or sent.
    WrongServer,
    /// The arguments were not `--pipe <name>`; nothing was done.
    Usage,
    /// The pipe failed before a response could be sent.
    Failed,
} // End of enum HelperExit.

impl HelperExit {
    /// The process exit code: 0 answered, 1 failed, 2 usage, 3 wrong server.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Answered => 0,
            Self::Failed => 1,
            Self::Usage => 2,
            Self::WrongServer => 3,
        } // End of match self.
    } // End of fn code.
} // End of impl HelperExit.

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperArgs {
    /// The pipe to connect to (`\\.\pipe\candor-...`).
    pub pipe_name: String,
} // End of struct HelperArgs.

/// A command line that is not `--pipe <name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ArgsError {
    /// Not exactly `--pipe <name>`.
    #[error("usage: candor-elevated --pipe <name>")]
    Usage,
    /// The name is not text.
    #[error("the pipe name is not valid text")]
    NotText,
} // End of enum ArgsError.

impl ToMessage for ArgsError {
    fn to_message(&self) -> Message {
        Message::new("elevated-usage")
    } // End of fn to_message.
} // End of impl ToMessage for ArgsError.

/// Parses the arguments after the program name: exactly `--pipe <name>`. The name itself is
/// validated by the pipe client.
///
/// # Errors
///
/// [`ArgsError`] for anything else.
pub fn parse_args(args: &[OsString]) -> Result<HelperArgs, ArgsError> {
    let [switch, name] = args else {
        return Err(ArgsError::Usage);
    }; // End of let-else parts.
    let is_pipe_switch = switch.as_os_str() == PIPE_SWITCH;

    if !is_pipe_switch {
        return Err(ArgsError::Usage);
    } // End of if is_pipe_switch.

    let pipe_name: String = name.to_str().ok_or(ArgsError::NotText)?.to_owned();

    Ok(HelperArgs { pipe_name })
} // End of fn parse_args.

/// Renders `message` in en-US from the helper's own Fluent files.
///
/// # Errors
///
/// A short fixed English diagnostic when the files are broken or the id is unknown (a build
/// defect the CLI i18n tests catch first).
pub fn render(message: &Message) -> Result<String, &'static str> {
    let bundle: FluentBundle<FluentResource> = load_bundle()?;
    let pattern = bundle
        .get_message(message.id())
        .and_then(|found| found.value())
        .ok_or("candor-elevated: unknown message id")?;
    let args: FluentArgs<'_> = fluent_args(message);
    let mut errors = Vec::new();
    let text: String = bundle
        .format_pattern(pattern, Some(&args), &mut errors)
        .into_owned();
    let has_errors = !errors.is_empty();

    if has_errors {
        return Err("candor-elevated: message could not be rendered");
    } // End of if has_errors.

    Ok(text)
} // End of fn render.

/// The en-US bundle of the helper's messages.
fn load_bundle() -> Result<FluentBundle<FluentResource>, &'static str> {
    let language: LanguageIdentifier = "en-US"
        .parse()
        .map_err(|_| "candor-elevated: invalid locale")?;
    let mut bundle: FluentBundle<FluentResource> = FluentBundle::new(vec![language]);

    bundle.set_use_isolating(false);
    for source in [ELEVATED_FTL, ERROR_FTL] {
        let resource = FluentResource::try_new(source.to_owned())
            .map_err(|_| "candor-elevated: a Fluent file has syntax errors")?;

        bundle
            .add_resource(resource)
            .map_err(|_| "candor-elevated: a message is defined twice")?;
    } // End of for source.

    Ok(bundle)
} // End of fn load_bundle.

/// The message's arguments as Fluent values.
fn fluent_args(message: &Message) -> FluentArgs<'_> {
    let mut args = FluentArgs::new();

    for (name, value) in message.args() {
        let fluent: FluentValue<'_> = match value {
            MessageArg::Text(text) => FluentValue::from(text.as_str()),
            MessageArg::Integer(number) => FluentValue::from(*number),
            MessageArg::Unsigned(number) => FluentValue::from(*number),
            MessageArg::Decimal(number) => FluentValue::from(*number),
            // A future argument kind renders as nothing rather than failing the message.
            _ => FluentValue::None,
        }; // End of match value.

        args.set(name.as_ref(), fluent);
    } // End of for name.

    args
} // End of fn fluent_args.

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    } // End of fn os.

    #[test]
    fn only_the_pipe_switch_is_accepted() {
        let parsed = parse_args(&os(&["--pipe", r"\\.\pipe\candor-ab"])).unwrap();

        assert_eq!(parsed.pipe_name, r"\\.\pipe\candor-ab");
        assert_eq!(parse_args(&os(&[])), Err(ArgsError::Usage));
        assert_eq!(parse_args(&os(&["--pipe"])), Err(ArgsError::Usage));
        assert_eq!(parse_args(&os(&["--other", "x"])), Err(ArgsError::Usage));
        assert_eq!(
            parse_args(&os(&["--pipe", "x", "--extra"])),
            Err(ArgsError::Usage)
        );
    } // End of fn only_the_pipe_switch_is_accepted.

    #[test]
    fn usage_renders_from_fluent() {
        let text: String = render(&ArgsError::Usage.to_message()).unwrap();

        assert!(text.contains("--pipe"), "{text}");
    } // End of fn usage_renders_from_fluent.

    #[test]
    fn every_refusal_reason_renders() {
        let error = candor_core::elevation::ProtocolError::Refused(
            candor_core::elevation::RefusalReason::FileKeyMismatch,
        );
        let text: String = render(&error.to_message()).unwrap();

        assert!(text.contains("confirmed plan"), "{text}");
    } // End of fn every_refusal_reason_renders.

    #[test]
    fn exit_codes_are_distinct() {
        let codes: Vec<u8> = [
            HelperExit::Answered,
            HelperExit::Failed,
            HelperExit::Usage,
            HelperExit::WrongServer,
        ]
        .iter()
        .map(|exit| exit.code())
        .collect();

        assert_eq!(codes, vec![0, 1, 2, 3]);
    } // End of fn exit_codes_are_distinct.
} // End of mod tests.
