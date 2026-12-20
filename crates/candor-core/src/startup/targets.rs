//! What a startup item starts: Run commands split with `command_line::parse`, Startup-folder
//! shortcuts resolved with `lnk::parse`, task actions; and which of those programs may have
//! their signature read (local absolute paths only: never a network share).

use std::path::{Component, Path, PathBuf, Prefix};

use candor_fs_parsers::command_line::{self, ParsedCommand};
use candor_fs_parsers::lnk::{self, LinkTarget, TargetKind};
use candor_os::{TaskAction, WideText};

use super::model::CommandTarget;
use super::text::expand_environment;

/// The program name shown for an `msiexec` product-code command.
const MSIEXEC: &str = "msiexec.exe";
/// `"`.
const QUOTE: u16 = 0x22;
/// ` `.
const SPACE: u16 = 0x20;

/// The target of a command line, or `None` when it cannot be split.
#[must_use]
pub(crate) fn command_target(
    command: &WideText,
    environment: &[(WideText, WideText)],
) -> Option<CommandTarget> {
    let parsed: ParsedCommand = command_line::parse(command.units()).ok()?;

    match parsed {
        ParsedCommand::Program(split) => {
            let arguments = WideText::from_units(split.arguments);

            Some(program_target(&split.program, arguments, environment))
        }
        ParsedCommand::Msi { product_code } => {
            let program: Vec<u16> = MSIEXEC.encode_utf16().collect();
            let arguments = WideText::from_str_units(&product_code);

            Some(program_target(&program, arguments, environment))
        }
    } // End of match parsed.
} // End of fn command_target.

/// The target of a task's first action (surrounding quotes removed), or `None` without one.
#[must_use]
pub(crate) fn task_target(
    actions: &[TaskAction],
    environment: &[(WideText, WideText)],
) -> Option<CommandTarget> {
    let action: &TaskAction = actions.first()?;
    let program: &[u16] = unquote(action.program.units());
    let arguments: WideText = action.arguments.clone().unwrap_or_default();

    Some(program_target(program, arguments, environment))
} // End of fn task_target.

/// A task's first action as one command line (program, a space, arguments), for display.
#[must_use]
pub(crate) fn task_command(actions: &[TaskAction]) -> Option<WideText> {
    let action: &TaskAction = actions.first()?;
    let mut units: Vec<u16> = action.program.units().to_vec();

    if let Some(arguments) = action.arguments.as_ref() {
        let has_arguments = !arguments.is_empty();

        if has_arguments {
            units.push(SPACE);
            units.extend_from_slice(arguments.units());
        } // End of if has_arguments.
    } // End of if let arguments.

    Some(WideText::from_units(units))
} // End of fn task_command.

/// The target of a Startup-folder shortcut, or `None` when the shortcut cannot be read.
/// A relative target is resolved against the shortcut's own folder.
#[must_use]
pub(crate) fn shortcut_target(bytes: &[u8], shortcut_path: Option<&Path>) -> Option<CommandTarget> {
    let link: LinkTarget = lnk::parse(bytes).ok()?.target()?;
    let is_relative = link.kind == TargetKind::Relative;
    let folder: Option<&Path> = shortcut_path.and_then(Path::parent);
    let program: PathBuf = match (is_relative, folder) {
        (true, Some(folder)) => folder.join(&link.path),
        _ => PathBuf::from(&link.path),
    }; // End of match (is_relative, folder).

    Some(file_target(program))
} // End of fn shortcut_target.

/// A Startup-folder file that is itself the program.
#[must_use]
pub(crate) fn file_target(program: PathBuf) -> CommandTarget {
    let display: String = program.display().to_string();

    CommandTarget {
        expanded: program.clone(),
        program,
        arguments: WideText::default(),
        display,
    }
} // End of fn file_target.

/// The program whose signature may be read: absolute, local and not a device path.
#[must_use]
pub(crate) fn verifiable_program(target: &CommandTarget) -> Option<&Path> {
    let path: &Path = &target.expanded;
    let is_absolute = path.is_absolute();
    let is_remote_or_device = has_remote_or_device_prefix(path);

    (is_absolute && !is_remote_or_device).then_some(path)
} // End of fn verifiable_program.

/// True when `path` is on a network share (`\\host\share`, `\\?\UNC\...`) or a device
/// namespace path (`\\.\...`); reading such a file could use the network or a device.
#[must_use]
pub(crate) fn has_remote_or_device_prefix(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => is_remote_or_device(prefix.kind()),
        _ => false,
    } // End of match first component.
} // End of fn has_remote_or_device_prefix.

/// True for UNC and device-namespace prefixes.
fn is_remote_or_device(prefix: Prefix<'_>) -> bool {
    matches!(
        prefix,
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) | Prefix::DeviceNS(..)
    )
} // End of fn is_remote_or_device.

/// The target for `program` (UTF-16, unexpanded) with `arguments`.
fn program_target(
    program: &[u16],
    arguments: WideText,
    environment: &[(WideText, WideText)],
) -> CommandTarget {
    let expanded_units: Vec<u16> = expand_environment(program, environment);
    let display: String = String::from_utf16_lossy(&expanded_units);
    let exact_program: PathBuf =
        PathBuf::from(WideText::from_units(program.to_vec()).to_os_string());
    let expanded: PathBuf = PathBuf::from(WideText::from_units(expanded_units).to_os_string());

    CommandTarget {
        program: exact_program,
        arguments,
        display,
        expanded,
    }
} // End of fn program_target.

/// `units` without one pair of surrounding double quotes.
fn unquote(units: &[u16]) -> &[u16] {
    let is_quoted =
        units.len() >= 2 && units.first() == Some(&QUOTE) && units.last() == Some(&QUOTE);

    if is_quoted {
        units.get(1..units.len() - 1).unwrap_or(units)
    } else {
        units
    } // End of if is_quoted.
} // End of fn unquote.

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> WideText {
        WideText::from_str_units(value)
    } // End of fn text.

    #[test]
    fn task_action_quotes_are_removed_and_arguments_kept() {
        let actions: Vec<TaskAction> = vec![TaskAction {
            program: text(r#""C:\Tools\up.exe""#),
            arguments: Some(text("/check now")),
        }];
        let target: Option<CommandTarget> = task_target(&actions, &[]);
        let command: Option<WideText> = task_command(&actions);

        assert_eq!(
            target.as_ref().map(|target| target.display.as_str()),
            Some(r"C:\Tools\up.exe")
        );
        assert_eq!(
            target.map(|target| target.arguments),
            Some(text("/check now"))
        );
        assert_eq!(command, Some(text(r#""C:\Tools\up.exe" /check now"#)));
    } // End of fn task_action_quotes_are_removed_and_arguments_kept.

    #[test]
    fn no_action_gives_no_target() {
        assert_eq!(task_target(&[], &[]), None);
        assert_eq!(task_command(&[]), None);
    } // End of fn no_action_gives_no_target.

    #[test]
    fn network_device_and_relative_programs_are_not_verified() {
        let paths: [&str; 4] = [
            r"\\server\share\tool.exe",
            r"\\?\UNC\server\share\tool.exe",
            r"\\.\device\tool.exe",
            r"tool.exe",
        ];

        for path in paths {
            let target: CommandTarget = file_target(PathBuf::from(path));

            assert_eq!(verifiable_program(&target), None, "{path}");
        } // End of for path.

        let local: CommandTarget = file_target(PathBuf::from(r"C:\Tools\tool.exe"));

        assert!(verifiable_program(&local).is_some());
    } // End of fn network_device_and_relative_programs_are_not_verified.

    #[test]
    fn unreadable_shortcut_gives_no_target() {
        assert_eq!(shortcut_target(&[0, 1, 2], None), None);
    } // End of fn unreadable_shortcut_gives_no_target.
} // End of mod tests.
