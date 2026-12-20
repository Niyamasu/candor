//! The fixed catalogue of OS commands the elevated helper may run, and the Disk Cleanup handler
//! table.
//!
//! A command is allowed only when its program and every argument equal a catalogue entry
//! exactly (case included). The parameterized entries accept only validated values:
//! `vssadmin resize shadowstorage` a drive letter pair and a maximum size, `chkdsk X: /scan`
//! and `Optimize-Volume -DriveLetter X` (with exactly one of `-ReTrim`, `-Defrag` or
//! `-Analyze`) one upper-case drive letter. The restore-point command (`Checkpoint-Computer`)
//! is a fixed entry. Nothing here runs anything; the executors and `candor-elevated` all call
//! [`is_allowed`] before a run.

use std::ffi::{OsStr, OsString};

use candor_os::{OsCommand, SystemProgram};

use crate::care::restore_point_command;

/// The `cleanmgr /sagerun:NNNN` profile number Candor writes `StateFlagsNNNN` values for. An
/// unusual number, so no profile a user set up with `/sageset` is reused.
pub const DISK_CLEANUP_PROFILE: u16 = 4277;

/// The value of `StateFlagsNNNN` that selects a handler for `/sagerun:NNNN`.
pub const STATE_FLAGS_SELECTED: u32 = 2;

/// The rule-id prefix of the Disk Cleanup handler rules.
pub const DISK_CLEANUP_RULE_PREFIX: &str = "win.cleanmgr.";

/// The seven Disk Cleanup handlers Candor may select (PLAN.md part B, read with `reg query` on
/// 2026-12-19), keyed by rule id: `(rule id, handler key name under VolumeCaches)`.
pub const DISK_CLEANUP_HANDLERS: [(&str, &str); 7] = [
    ("win.cleanmgr.update-cleanup", "Update Cleanup"),
    (
        "win.cleanmgr.delivery-optimization-files",
        "Delivery Optimization Files",
    ),
    ("win.cleanmgr.thumbnail-cache", "Thumbnail Cache"),
    (
        "win.cleanmgr.windows-error-reporting-files",
        "Windows Error Reporting Files",
    ),
    (
        "win.cleanmgr.system-error-dump-files",
        "System error memory dump files",
    ),
    (
        "win.cleanmgr.previous-installations",
        "Previous Installations",
    ),
    ("win.cleanmgr.d3d-shader-cache", "D3D Shader Cache"),
];

/// The fixed (non-parameterized) catalogue entries: program and exact arguments.
const FIXED_COMMANDS: [(SystemProgram, &[&str]); 8] = [
    // WinSxS dry run: actual size and whether a cleanup is recommended.
    (
        SystemProgram::Dism,
        &["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
    ),
    // WinSxS cleanup (keeps the ability to uninstall updates).
    (
        SystemProgram::Dism,
        &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
    ),
    // WinSxS cleanup that also removes superseded versions (a separate, explicit choice).
    (
        SystemProgram::Dism,
        &[
            "/Online",
            "/Cleanup-Image",
            "/StartComponentCleanup",
            "/ResetBase",
        ],
    ),
    // Disk Cleanup with only the confirmed handlers selected under the fixed profile.
    (SystemProgram::Cleanmgr, &["/sagerun:4277"]),
    // Delivery Optimization cache (keeps pinned files).
    (
        SystemProgram::WindowsPowerShell,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Delete-DeliveryOptimizationCache -Force",
        ],
    ),
    // Hibernation file.
    (SystemProgram::Powercfg, &["/hibernate", "off"]),
    // Hibernation dry run: the available sleep states (read-only).
    (SystemProgram::Powercfg, &["/a"]),
    // Shadow storage dry run (read-only).
    (SystemProgram::Vssadmin, &["list", "shadowstorage"]),
];

/// The largest shadow-storage size number accepted (digits only, before the unit).
const MAX_SIZE_DIGITS: usize = 12;

/// The units `vssadmin resize shadowstorage /MaxSize=` accepts, besides a percentage.
const SIZE_UNITS: [&str; 6] = ["KB", "MB", "GB", "TB", "PB", "EB"];

/// The Windows PowerShell switches placed before a fixed cmdlet line.
const POWERSHELL_SWITCHES: [&str; 3] = ["-NoProfile", "-NonInteractive", "-Command"];

/// The start of the `Optimize-Volume` line, before the drive letter.
const OPTIMIZE_VOLUME_PREFIX: &str = "Optimize-Volume -DriveLetter ";

/// The `Optimize-Volume` switch of an analysis-only run.
const OPTIMIZE_ANALYZE_SWITCH: &str = " -Analyze";

/// The `Optimize-Volume` switch of a re-trim (SSD with TRIM).
const OPTIMIZE_RETRIM_SWITCH: &str = " -ReTrim";

/// The `Optimize-Volume` switch of a defragmentation (HDD).
const OPTIMIZE_DEFRAG_SWITCH: &str = " -Defrag";

/// What an `Optimize-Volume` run does (PLAN.md F.2). The cmdlet's default for the media type
/// is named explicitly, so the hashed command binds what runs: never a defragmentation where
/// a re-trim was planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptimizeMode {
    /// `-ReTrim`: the default for an SSD with TRIM.
    Retrim,
    /// `-Defrag`: the default for an HDD (the cmdlet analyzes first).
    Defrag,
    /// `-Analyze` only (a dry run that changes nothing).
    AnalyzeOnly,
} // End of enum OptimizeMode.

/// True when `command` equals a catalogue entry exactly, or is a `vssadmin resize
/// shadowstorage` with a valid drive pair and size.
#[must_use]
pub fn is_allowed(command: &OsCommand) -> bool {
    let is_fixed = FIXED_COMMANDS
        .iter()
        .any(|(program, args)| matches_fixed(command, *program, args));

    is_fixed
        || is_shadow_storage_resize(command)
        || is_restore_point(command)
        || is_chkdsk_scan(command)
        || is_optimize_volume(command)
} // End of fn is_allowed.

/// Builds `chkdsk X: /scan` (online NTFS scan; never `/f` or `/r`), or `None` when the drive
/// letter is not `A`-`Z`.
#[must_use]
pub fn chkdsk_scan(drive: char) -> Option<OsCommand> {
    let is_valid = is_drive_letter(drive);

    is_valid.then(|| OsCommand {
        program: SystemProgram::Chkdsk,
        args: vec![OsString::from(format!("{drive}:")), OsString::from("/scan")],
    })
} // End of fn chkdsk_scan.

/// Builds `powershell -NoProfile -NonInteractive -Command "Optimize-Volume -DriveLetter X -M"`
/// with the switch of `mode` (`-ReTrim`, `-Defrag` or `-Analyze`), or `None` when the drive
/// letter is not `A`-`Z`.
#[must_use]
pub fn optimize_volume(drive: char, mode: OptimizeMode) -> Option<OsCommand> {
    let is_valid = is_drive_letter(drive);
    let suffix: &str = match mode {
        OptimizeMode::Retrim => OPTIMIZE_RETRIM_SWITCH,
        OptimizeMode::Defrag => OPTIMIZE_DEFRAG_SWITCH,
        OptimizeMode::AnalyzeOnly => OPTIMIZE_ANALYZE_SWITCH,
    }; // End of match mode.

    is_valid.then(|| {
        let script: String = format!("{OPTIMIZE_VOLUME_PREFIX}{drive}{suffix}");
        let args: Vec<OsString> = POWERSHELL_SWITCHES
            .iter()
            .map(OsString::from)
            .chain([OsString::from(script)])
            .collect();

        OsCommand {
            program: SystemProgram::WindowsPowerShell,
            args,
        }
    })
} // End of fn optimize_volume.

/// True when `command` is the fixed restore-point command.
fn is_restore_point(command: &OsCommand) -> bool {
    *command == restore_point_command()
} // End of fn is_restore_point.

/// True when `command` is `chkdsk X: /scan` with an upper-case drive letter.
fn is_chkdsk_scan(command: &OsCommand) -> bool {
    let is_chkdsk = command.program == SystemProgram::Chkdsk;
    let first: Option<&str> = command.args.first().and_then(|arg| arg.to_str());
    let drive: Option<char> = first
        .filter(|_| is_chkdsk)
        .and_then(|text| drive_of(text, ""));
    let rebuilt: Option<OsCommand> = drive.and_then(chkdsk_scan);

    rebuilt.as_ref() == Some(command)
} // End of fn is_chkdsk_scan.

/// True when `command` is an `Optimize-Volume` line of [`optimize_volume`].
fn is_optimize_volume(command: &OsCommand) -> bool {
    let is_powershell = command.program == SystemProgram::WindowsPowerShell;
    let script: Option<&str> = command.args.last().and_then(|arg| arg.to_str());
    let rest: Option<&str> = script
        .filter(|_| is_powershell)
        .and_then(|text| text.strip_prefix(OPTIMIZE_VOLUME_PREFIX));
    let mut characters = rest.unwrap_or_default().chars();
    let drive: Option<char> = characters.next();
    let mode: Option<OptimizeMode> = match characters.as_str() {
        OPTIMIZE_RETRIM_SWITCH => Some(OptimizeMode::Retrim),
        OPTIMIZE_DEFRAG_SWITCH => Some(OptimizeMode::Defrag),
        OPTIMIZE_ANALYZE_SWITCH => Some(OptimizeMode::AnalyzeOnly),
        _ => None,
    }; // End of match tail.
    let rebuilt: Option<OsCommand> = drive
        .zip(mode)
        .and_then(|(letter, chosen)| optimize_volume(letter, chosen));

    rebuilt.as_ref() == Some(command)
} // End of fn is_optimize_volume.

/// Every fixed catalogue entry as an [`OsCommand`] (the parameterized resize is built with
/// [`shadow_storage_resize`]).
#[must_use]
pub fn fixed_commands() -> Vec<OsCommand> {
    FIXED_COMMANDS
        .iter()
        .map(|(program, args)| command_of(*program, args))
        .collect()
} // End of fn fixed_commands.

/// The Disk Cleanup run command: `cleanmgr /sagerun:` [`DISK_CLEANUP_PROFILE`].
#[must_use]
pub fn disk_cleanup_command() -> OsCommand {
    let argument: String = format!("/sagerun:{DISK_CLEANUP_PROFILE}");

    OsCommand {
        program: SystemProgram::Cleanmgr,
        args: vec![OsString::from(argument)],
    }
} // End of fn disk_cleanup_command.

/// The Disk Cleanup handler key name of the rule `rule_id`, or `None` when the rule is not one
/// of the seven handler rules.
#[must_use]
pub fn disk_cleanup_handler(rule_id: &str) -> Option<&'static str> {
    DISK_CLEANUP_HANDLERS
        .iter()
        .find(|(id, _)| *id == rule_id)
        .map(|(_, handler)| *handler)
} // End of fn disk_cleanup_handler.

/// The rule id whose handler key name is `handler`, or `None` for any other name.
#[must_use]
pub fn disk_cleanup_rule(handler: &str) -> Option<&'static str> {
    DISK_CLEANUP_HANDLERS
        .iter()
        .find(|(_, name)| *name == handler)
        .map(|(id, _)| *id)
} // End of fn disk_cleanup_rule.

/// The registry value name of the fixed profile: `StateFlags4277`.
#[must_use]
pub fn state_flags_value_name() -> String {
    format!("StateFlags{DISK_CLEANUP_PROFILE:04}")
} // End of fn state_flags_value_name.

/// Builds `vssadmin resize shadowstorage /For=X: /On=Y: /MaxSize=size`, or `None` when a drive
/// letter is not `A`-`Z` or the size is not `<digits><unit>` or `<1-100>%`.
#[must_use]
pub fn shadow_storage_resize(for_drive: char, on_drive: char, max_size: &str) -> Option<OsCommand> {
    let is_valid = is_drive_letter(for_drive) && is_drive_letter(on_drive) && is_size(max_size);

    is_valid.then(|| {
        let args: [String; 5] = [
            "resize".to_owned(),
            "shadowstorage".to_owned(),
            format!("/For={for_drive}:"),
            format!("/On={on_drive}:"),
            format!("/MaxSize={max_size}"),
        ];

        OsCommand {
            program: SystemProgram::Vssadmin,
            args: args.into_iter().map(OsString::from).collect(),
        }
    })
} // End of fn shadow_storage_resize.

/// True when `command` is `program` with exactly `args`.
fn matches_fixed(command: &OsCommand, program: SystemProgram, args: &[&str]) -> bool {
    let is_same_program = command.program == program;
    let is_same_length = command.args.len() == args.len();
    let is_same_args = command
        .args
        .iter()
        .zip(args)
        .all(|(given, expected)| given.as_os_str() == OsStr::new(expected));

    is_same_program && is_same_length && is_same_args
} // End of fn matches_fixed.

/// Builds the [`OsCommand`] of a fixed entry.
fn command_of(program: SystemProgram, args: &[&str]) -> OsCommand {
    OsCommand {
        program,
        args: args.iter().map(OsString::from).collect(),
    }
} // End of fn command_of.

/// True when `command` is a valid `vssadmin resize shadowstorage`.
fn is_shadow_storage_resize(command: &OsCommand) -> bool {
    let is_vssadmin = command.program == SystemProgram::Vssadmin;
    let texts: Option<Vec<&str>> = command.args.iter().map(|arg| arg.to_str()).collect();

    'done: {
        let Some(texts) = texts.filter(|_| is_vssadmin) else {
            break 'done false;
        }; // End of let-else texts.
        let [verb, noun, for_arg, on_arg, size_arg] = texts.as_slice() else {
            break 'done false;
        }; // End of let-else parts.
        let is_verb = *verb == "resize" && *noun == "shadowstorage";
        let for_drive: Option<char> = drive_of(for_arg, "/For=");
        let on_drive: Option<char> = drive_of(on_arg, "/On=");
        let size: Option<&str> = size_arg.strip_prefix("/MaxSize=");

        match (for_drive, on_drive, size) {
            (Some(for_letter), Some(on_letter), Some(max_size)) => {
                let rebuilt: Option<OsCommand> =
                    shadow_storage_resize(for_letter, on_letter, max_size);

                is_verb && rebuilt.as_ref() == Some(command)
            }
            _ => false,
        } // End of match parts.
    } // End of block 'done.
} // End of fn is_shadow_storage_resize.

/// The drive letter of `X:` after `prefix`, or `None`.
fn drive_of(argument: &str, prefix: &str) -> Option<char> {
    let rest: &str = argument.strip_prefix(prefix)?;
    let mut characters = rest.chars();
    let letter: char = characters.next()?;
    let is_drive_form = characters.as_str() == ":";

    is_drive_form.then_some(letter)
} // End of fn drive_of.

/// True for `A` to `Z` (upper case only, so the command text is canonical).
fn is_drive_letter(letter: char) -> bool {
    letter.is_ascii_uppercase()
} // End of fn is_drive_letter.

/// True for `<1-12 digits><unit>` with a non-zero number, or `<1-100>%`.
fn is_size(text: &str) -> bool {
    match text.strip_suffix('%') {
        Some(percent) => is_percentage(percent),
        None => is_sized_number(text),
    } // End of match suffix.
} // End of fn is_size.

/// True for a whole percentage from 1 to 100 without leading zeros.
fn is_percentage(text: &str) -> bool {
    let value: Option<u8> = canonical_number(text, 3).and_then(|number| u8::try_from(number).ok());

    value.is_some_and(|percent| (1..=100).contains(&percent))
} // End of fn is_percentage.

/// True for `<digits><unit>` with a non-zero number and a known unit.
fn is_sized_number(text: &str) -> bool {
    SIZE_UNITS.iter().any(|unit| {
        text.strip_suffix(unit)
            .and_then(|digits| canonical_number(digits, MAX_SIZE_DIGITS))
            .is_some_and(|number| number > 0)
    })
} // End of fn is_sized_number.

/// The value of an ASCII decimal number with at most `max_digits` digits and no leading zero.
fn canonical_number(text: &str, max_digits: usize) -> Option<u64> {
    let is_digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let is_short = text.len() <= max_digits;
    let has_leading_zero = text.len() > 1 && text.starts_with('0');
    let is_canonical = is_digits && is_short && !has_leading_zero;

    if is_canonical {
        text.parse::<u64>().ok()
    } else {
        None
    } // End of if is_canonical.
} // End of fn canonical_number.

#[cfg(test)]
mod tests {
    use super::*;

    fn command(program: SystemProgram, args: &[&str]) -> OsCommand {
        command_of(program, args)
    } // End of fn command.

    #[test]
    fn every_fixed_entry_is_allowed() {
        for entry in fixed_commands() {
            assert!(is_allowed(&entry), "{entry:?}");
        } // End of for entry.

        assert!(is_allowed(&disk_cleanup_command()));
    } // End of fn every_fixed_entry_is_allowed.

    #[test]
    fn handler_table_maps_both_ways() {
        for (rule, handler) in DISK_CLEANUP_HANDLERS {
            assert!(rule.starts_with(DISK_CLEANUP_RULE_PREFIX));
            assert_eq!(disk_cleanup_handler(rule), Some(handler));
            assert_eq!(disk_cleanup_rule(handler), Some(rule));
        } // End of for rule.

        assert_eq!(disk_cleanup_handler("win.cleanmgr.temporary-files"), None);
        assert_eq!(disk_cleanup_rule("Temporary Files"), None);
    } // End of fn handler_table_maps_both_ways.

    #[test]
    fn state_flags_name_has_four_digits() {
        assert_eq!(state_flags_value_name(), "StateFlags4277");
    } // End of fn state_flags_name_has_four_digits.

    #[test]
    fn size_validation_accepts_units_and_percentages() {
        assert!(is_size("10GB"));
        assert!(is_size("320MB"));
        assert!(is_size("20%"));
        assert!(is_size("100%"));
        assert!(!is_size("0GB"));
        assert!(!is_size("010GB"));
        assert!(!is_size("101%"));
        assert!(!is_size("0%"));
        assert!(!is_size("UNBOUNDED"));
        assert!(!is_size("10gb"));
        assert!(!is_size("10 GB"));
        assert!(!is_size("1234567890123GB"));
    } // End of fn size_validation_accepts_units_and_percentages.

    #[test]
    fn restore_point_chkdsk_and_optimize_entries_are_allowed() {
        assert!(is_allowed(&restore_point_command()));
        assert!(is_allowed(&chkdsk_scan('D').unwrap()));
        assert!(is_allowed(
            &optimize_volume('E', OptimizeMode::Retrim).unwrap()
        ));
        assert!(is_allowed(
            &optimize_volume('E', OptimizeMode::Defrag).unwrap()
        ));
        assert!(is_allowed(
            &optimize_volume('E', OptimizeMode::AnalyzeOnly).unwrap()
        ));
    } // End of fn restore_point_chkdsk_and_optimize_entries_are_allowed.

    #[test]
    fn other_drive_strings_and_switches_are_refused() {
        assert!(chkdsk_scan('d').is_none());
        assert!(chkdsk_scan('1').is_none());
        assert!(optimize_volume('é', OptimizeMode::Retrim).is_none());

        let refused: [OsCommand; 10] = [
            command(SystemProgram::Chkdsk, &["D:", "/f"]),
            command(SystemProgram::Chkdsk, &["D:", "/scan", "/r"]),
            command(SystemProgram::Chkdsk, &["d:", "/scan"]),
            command(SystemProgram::Chkdsk, &["DE:", "/scan"]),
            command(SystemProgram::Chkdsk, &["D:\\", "/scan"]),
            command(SystemProgram::Chkdsk, &["\\\\?\\Volume{x}", "/scan"]),
            command(
                SystemProgram::WindowsPowerShell,
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Optimize-Volume -DriveLetter D -Defrag -ReTrim",
                ],
            ),
            command(
                SystemProgram::WindowsPowerShell,
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Optimize-Volume -DriveLetter D; Remove-Item x",
                ],
            ),
            command(
                SystemProgram::WindowsPowerShell,
                &["-Command", "Optimize-Volume -DriveLetter D -ReTrim"],
            ),
            command(
                SystemProgram::WindowsPowerShell,
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Optimize-Volume -DriveLetter D",
                ],
            ),
        ];

        for entry in refused {
            assert!(!is_allowed(&entry), "{entry:?}");
        } // End of for entry.
    } // End of fn other_drive_strings_and_switches_are_refused.

    #[test]
    fn resize_requires_upper_case_drive_letters() {
        assert!(shadow_storage_resize('C', 'D', "10GB").is_some());
        assert!(shadow_storage_resize('c', 'C', "10GB").is_none());
        assert!(shadow_storage_resize('1', 'C', "10GB").is_none());
        assert!(!is_allowed(&command(
            SystemProgram::Vssadmin,
            &["resize", "shadowstorage", "/For=C:", "/On=C:"],
        )));
    } // End of fn resize_requires_upper_case_drive_letters.
} // End of mod tests.
