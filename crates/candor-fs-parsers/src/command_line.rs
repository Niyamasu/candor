//! Splitting an `UninstallString` (or a Run value) into its program and argument tail, in
//! UTF-16 units, without a shell (PLAN.md E.1).
//!
//! Forms handled: a quoted program (`"C:\x\unins000.exe" /SILENT`); an unquoted program whose
//! path ends at the first `.exe` followed by a space or the end
//! (`C:\Program Files\x\uninst.exe /S`); `MsiExec.exe /I{GUID}` or `/X{GUID}`, recognized as
//! an MSI product code. Environment variables (`%ProgramFiles%`) are left unexpanded; the
//! caller expands them. `rundll32` and script hosts are reported as such, never run.
//!
//! Rules, in order:
//! 1. More than [`MAX_COMMAND_UNITS`] units: [`FormatError::TooLarge`].
//! 2. Leading spaces and tabs are skipped; nothing left: [`FormatError::Invalid`] (`empty`).
//! 3. A leading `"` ends at the next `"` (none: [`FormatError::Malformed`] at the opening
//!    quote); an empty program between the quotes: [`FormatError::Invalid`] (`program`).
//! 4. Otherwise the program ends after the first `.exe` (any case) that is followed by a space,
//!    a tab or the end; with no such `.exe`, it ends at the first space or tab.
//! 5. When the program's file name is `msiexec` or `msiexec.exe` (any case) and the arguments
//!    hold a `/I` or `/X` switch (any case, at the start or after a space or tab) followed,
//!    after optional spaces, by a `{8-4-4-4-12}` hexadecimal GUID that ends the argument, the
//!    result is [`ParsedCommand::Msi`] with the GUID in upper case. Any other `msiexec` line
//!    stays a [`ParsedCommand::Program`].
//!
//! Units are never converted to `String` except the GUID, which is ASCII by construction.

use crate::format_error::FormatError;

/// The longest command line accepted, in UTF-16 units (the documented `CreateProcess` limit).
pub const MAX_COMMAND_UNITS: usize = 32_767;

/// The format name in errors.
const FORMAT: &str = "command line";

/// `"`.
const QUOTE: u16 = 0x22;

/// A space.
const SPACE: u16 = 0x20;

/// A horizontal tab.
const TAB: u16 = 0x09;

/// `/`.
const SLASH: u16 = 0x2F;

/// `\`.
const BACKSLASH: u16 = 0x5C;

/// `{`.
const OPEN_BRACE: u16 = 0x7B;

/// `}`.
const CLOSE_BRACE: u16 = 0x7D;

/// `-`.
const DASH: u16 = 0x2D;

/// The units of a `{8-4-4-4-12}` GUID, braces included.
const GUID_UNITS: usize = 38;

/// The positions of the dashes inside a braced GUID.
const GUID_DASHES: [usize; 4] = [9, 14, 19, 24];

/// A command line split into its program and its argument tail.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SplitCommand {
    /// The program, without quotes, unexpanded.
    pub program: Vec<u16>,
    /// Everything after the program, leading spaces removed, passed verbatim.
    pub arguments: Vec<u16>,
} // End of struct SplitCommand.

/// What a command line starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCommand {
    /// A program and its arguments.
    Program(SplitCommand),
    /// `msiexec` with `/I` or `/X` and a product code `{GUID}` (upper case).
    Msi {
        /// The product code.
        product_code: String,
    },
} // End of enum ParsedCommand.

/// Splits `units` into a program and an argument tail, recognizing `msiexec` product codes.
///
/// # Errors
///
/// [`FormatError::TooLarge`] above [`MAX_COMMAND_UNITS`]; [`FormatError::Malformed`] for an
/// unterminated quote; [`FormatError::Invalid`] for an empty command or no program.
pub fn parse(units: &[u16]) -> Result<ParsedCommand, FormatError> {
    check_size(units)?;

    let start: usize = skip_blanks(units, 0);
    let rest: &[u16] = units.get(start..).unwrap_or_default();
    let is_empty = rest.is_empty();

    if is_empty {
        return Err(FormatError::Invalid {
            format: FORMAT,
            field: "empty",
        });
    } // End of if is_empty.

    let split: SplitCommand = split_program(rest, start)?;
    let product_code: Option<String> = msi_product_code(&split);
    let parsed: ParsedCommand = match product_code {
        Some(product_code) => ParsedCommand::Msi { product_code },
        None => ParsedCommand::Program(split),
    }; // End of match product_code.

    Ok(parsed)
} // End of fn parse.

/// Refuses a command line longer than [`MAX_COMMAND_UNITS`].
fn check_size(units: &[u16]) -> Result<(), FormatError> {
    let size: usize = units.len();
    let is_too_large = size > MAX_COMMAND_UNITS;

    if is_too_large {
        return Err(FormatError::TooLarge {
            format: FORMAT,
            size,
            limit: MAX_COMMAND_UNITS,
        });
    } // End of if is_too_large.

    Ok(())
} // End of fn check_size.

/// True for a space or a tab.
fn is_blank(unit: u16) -> bool {
    unit == SPACE || unit == TAB
} // End of fn is_blank.

/// The index of the first non-blank unit at or after `from` (the length when none).
fn skip_blanks(units: &[u16], from: usize) -> usize {
    let tail: &[u16] = units.get(from..).unwrap_or_default();
    let blanks: usize = tail.iter().take_while(|unit| is_blank(**unit)).count();

    from.saturating_add(blanks)
} // End of fn skip_blanks.

/// Splits a non-empty, non-blank-led command into program and arguments; `base` is the
/// offset of `rest` in the caller's input, for error offsets.
fn split_program(rest: &[u16], base: usize) -> Result<SplitCommand, FormatError> {
    let is_quoted = rest.first() == Some(&QUOTE);
    let (program, after): (&[u16], usize) = if is_quoted {
        quoted_program(rest, base)?
    } else {
        unquoted_program(rest)
    }; // End of if is_quoted.
    let is_program_empty = program.is_empty();

    if is_program_empty {
        return Err(FormatError::Invalid {
            format: FORMAT,
            field: "program",
        });
    } // End of if is_program_empty.

    let arguments_start: usize = skip_blanks(rest, after);
    let arguments: &[u16] = rest.get(arguments_start..).unwrap_or_default();
    let split = SplitCommand {
        program: program.to_vec(),
        arguments: arguments.to_vec(),
    };

    Ok(split)
} // End of fn split_program.

/// The program between the leading quote and the next one, and the index after the closing
/// quote.
fn quoted_program(rest: &[u16], base: usize) -> Result<(&[u16], usize), FormatError> {
    let inside: &[u16] = rest.get(1..).unwrap_or_default();
    let Some(length) = inside.iter().position(|unit| *unit == QUOTE) else {
        return Err(FormatError::Malformed {
            format: FORMAT,
            offset: base,
        });
    }; // End of let-else length.
    let program: &[u16] = inside.get(..length).unwrap_or_default();
    let after: usize = length.saturating_add(2);

    Ok((program, after))
} // End of fn quoted_program.

/// The unquoted program (through the first `.exe` before a blank or the end, else up to the
/// first blank) and the index after it.
fn unquoted_program(rest: &[u16]) -> (&[u16], usize) {
    let end: usize = exe_end(rest)
        .or_else(|| rest.iter().position(|unit| is_blank(*unit)))
        .unwrap_or(rest.len());
    let program: &[u16] = rest.get(..end).unwrap_or_default();

    (program, end)
} // End of fn unquoted_program.

/// The index just after the first `.exe` (any case) followed by a blank or the end.
fn exe_end(units: &[u16]) -> Option<usize> {
    let extension: [u16; 4] = [0x2E, 0x65, 0x78, 0x65];

    units
        .windows(extension.len())
        .enumerate()
        .find(|(index, window)| is_exe_at(units, *index, window, &extension))
        .map(|(index, _)| index.saturating_add(extension.len()))
} // End of fn exe_end.

/// True when `window` (at `index`) is `.exe` and the unit after it is a blank or the end.
fn is_exe_at(units: &[u16], index: usize, window: &[u16], extension: &[u16; 4]) -> bool {
    let is_extension = eq_ascii_ignore_case(window, extension);
    let next: Option<&u16> = units.get(index.saturating_add(extension.len()));
    let ends_word = next.is_none_or(|unit| is_blank(*unit));

    is_extension && ends_word
} // End of fn is_exe_at.

/// Compares UTF-16 units with lower-case ASCII `expected`, ignoring ASCII case.
fn eq_ascii_ignore_case(units: &[u16], expected: &[u16]) -> bool {
    let is_same_length = units.len() == expected.len();

    is_same_length
        && units
            .iter()
            .zip(expected)
            .all(|(unit, wanted)| ascii_lower(*unit) == *wanted)
} // End of fn eq_ascii_ignore_case.

/// Lower-cases an ASCII letter unit; every other unit is returned unchanged.
fn ascii_lower(unit: u16) -> u16 {
    let is_upper = (0x41..=0x5A).contains(&unit);

    if is_upper { unit + 0x20 } else { unit }
} // End of fn ascii_lower.

/// The upper-case product code when `split` is an `msiexec /I` or `/X` line with a GUID.
fn msi_product_code(split: &SplitCommand) -> Option<String> {
    let is_msiexec = is_msiexec_program(&split.program);

    if is_msiexec {
        find_msi_guid(&split.arguments)
    } else {
        None
    } // End of if is_msiexec.
} // End of fn msi_product_code.

/// True when the program's file name is `msiexec` or `msiexec.exe` (any case).
fn is_msiexec_program(program: &[u16]) -> bool {
    let name_start: usize = program
        .iter()
        .rposition(|unit| *unit == BACKSLASH || *unit == SLASH)
        .map_or(0, |index| index.saturating_add(1));
    let name: &[u16] = program.get(name_start..).unwrap_or_default();
    let bare: Vec<u16> = "msiexec".encode_utf16().collect();
    let with_extension: Vec<u16> = "msiexec.exe".encode_utf16().collect();

    eq_ascii_ignore_case(name, &bare) || eq_ascii_ignore_case(name, &with_extension)
} // End of fn is_msiexec_program.

/// The first `/I{GUID}` or `/X{GUID}` (blanks allowed before the GUID) in `arguments`.
fn find_msi_guid(arguments: &[u16]) -> Option<String> {
    (0..arguments.len()).find_map(|index| guid_after_switch(arguments, index))
} // End of fn find_msi_guid.

/// The GUID of an install or uninstall switch starting at `index`, when there is one.
fn guid_after_switch(arguments: &[u16], index: usize) -> Option<String> {
    let is_switch_start = is_word_start(arguments, index)
        && arguments.get(index) == Some(&SLASH)
        && arguments
            .get(index.saturating_add(1))
            .is_some_and(|letter| is_install_letter(*letter));

    if is_switch_start {
        let guid_start: usize = skip_blanks(arguments, index.saturating_add(2));

        braced_guid_at(arguments, guid_start)
    } else {
        None
    } // End of if is_switch_start.
} // End of fn guid_after_switch.

/// True when `index` is the start of the arguments or follows a blank.
fn is_word_start(units: &[u16], index: usize) -> bool {
    let previous: Option<&u16> = index.checked_sub(1).and_then(|before| units.get(before));

    previous.is_none_or(|unit| is_blank(*unit))
} // End of fn is_word_start.

/// True for `I`, `i`, `X` or `x`.
fn is_install_letter(unit: u16) -> bool {
    let lower: u16 = ascii_lower(unit);

    lower == 0x69 || lower == 0x78
} // End of fn is_install_letter.

/// The upper-case `{8-4-4-4-12}` GUID at `start` that ends at a blank or the end.
fn braced_guid_at(units: &[u16], start: usize) -> Option<String> {
    let end: usize = start.checked_add(GUID_UNITS)?;
    let candidate: &[u16] = units.get(start..end)?;
    let next: Option<&u16> = units.get(end);
    let ends_word = next.is_none_or(|unit| is_blank(*unit));
    let is_guid = ends_word && is_braced_guid(candidate);

    if is_guid {
        Some(upper_ascii_text(candidate))
    } else {
        None
    } // End of if is_guid.
} // End of fn braced_guid_at.

/// True when `candidate` is exactly `{` 8-4-4-4-12 hex digits `}`.
fn is_braced_guid(candidate: &[u16]) -> bool {
    let last: usize = GUID_UNITS - 1;

    candidate.len() == GUID_UNITS
        && candidate
            .iter()
            .enumerate()
            .all(|(position, unit)| is_guid_unit(position, last, *unit))
} // End of fn is_braced_guid.

/// True when `unit` is what a braced GUID holds at `position`.
fn is_guid_unit(position: usize, last: usize, unit: u16) -> bool {
    if position == 0 {
        unit == OPEN_BRACE
    } else if position == last {
        unit == CLOSE_BRACE
    } else if GUID_DASHES.contains(&position) {
        unit == DASH
    } else {
        is_hex_digit(unit)
    } // End of if position.
} // End of fn is_guid_unit.

/// True for an ASCII hexadecimal digit.
fn is_hex_digit(unit: u16) -> bool {
    u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_hexdigit())
} // End of fn is_hex_digit.

/// Upper-cases ASCII units into a `String`; only called on a validated GUID (ASCII only).
fn upper_ascii_text(units: &[u16]) -> String {
    units
        .iter()
        .filter_map(|unit| u8::try_from(*unit).ok())
        .map(|byte| char::from(byte.to_ascii_uppercase()))
        .collect()
} // End of fn upper_ascii_text.

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    } // End of fn wide.

    fn program(program: &str, arguments: &str) -> ParsedCommand {
        ParsedCommand::Program(SplitCommand {
            program: wide(program),
            arguments: wide(arguments),
        })
    } // End of fn program.

    #[test]
    fn a_quoted_program_keeps_spaces_and_the_argument_tail_verbatim() {
        let parsed = parse(&wide(
            "  \"C:\\Program Files\\x\\unins000.exe\"   /SILENT  /x=\"a b\"",
        ))
        .unwrap();

        assert_eq!(
            parsed,
            program("C:\\Program Files\\x\\unins000.exe", "/SILENT  /x=\"a b\"")
        );
    } // End of fn a_quoted_program_keeps_spaces_and_the_argument_tail_verbatim.

    #[test]
    fn an_unquoted_program_ends_at_the_first_exe_before_a_blank() {
        let spaced = parse(&wide("C:\\Program Files\\x\\uninst.exe /S")).unwrap();
        let bare = parse(&wide("C:\\x\\UNINST.EXE")).unwrap();
        let inner_exe = parse(&wide("C:\\a.exed\\b.exe\t-q")).unwrap();
        let no_exe = parse(&wide("%SystemRoot%\\system32\\rundll32 shell32,Control")).unwrap();

        assert_eq!(spaced, program("C:\\Program Files\\x\\uninst.exe", "/S"));
        assert_eq!(bare, program("C:\\x\\UNINST.EXE", ""));
        assert_eq!(inner_exe, program("C:\\a.exed\\b.exe", "-q"));
        assert_eq!(
            no_exe,
            program("%SystemRoot%\\system32\\rundll32", "shell32,Control")
        );
    } // End of fn an_unquoted_program_ends_at_the_first_exe_before_a_blank.

    #[test]
    fn msiexec_install_and_uninstall_switches_give_an_upper_case_product_code() {
        let code: String = "{23170F69-40C1-2702-2201-000001000000}".to_owned();
        let lower_x = parse(&wide(
            "MsiExec.exe /x{23170f69-40c1-2702-2201-000001000000}",
        ))
        .unwrap();
        let upper_i = parse(&wide(
            "msiexec /I {23170F69-40C1-2702-2201-000001000000} /qn",
        ))
        .unwrap();
        let quoted = parse(&wide(
            "\"C:\\Windows\\System32\\msiexec.exe\" /qb /X{23170F69-40C1-2702-2201-000001000000}",
        ))
        .unwrap();

        for parsed in [lower_x, upper_i, quoted] {
            assert_eq!(
                parsed,
                ParsedCommand::Msi {
                    product_code: code.clone()
                }
            );
        } // End of for parsed.
    } // End of fn msiexec_install_and_uninstall_switches_give_an_upper_case_product_code.

    #[test]
    fn other_msiexec_lines_and_bad_guids_stay_programs() {
        let package = parse(&wide("msiexec.exe /i C:\\x\\setup.msi")).unwrap();
        let short_guid =
            parse(&wide("msiexec.exe /X{23170F69-40C1-2702-2201-00000100000}")).unwrap();
        let glued = parse(&wide(
            "msiexec.exe /X{23170F69-40C1-2702-2201-000001000000}x",
        ))
        .unwrap();
        let not_msiexec = parse(&wide(
            "notmsiexec.exe /X{23170F69-40C1-2702-2201-000001000000}",
        ))
        .unwrap();

        assert_eq!(package, program("msiexec.exe", "/i C:\\x\\setup.msi"));
        assert!(matches!(short_guid, ParsedCommand::Program(_)));
        assert!(matches!(glued, ParsedCommand::Program(_)));
        assert!(matches!(not_msiexec, ParsedCommand::Program(_)));
    } // End of fn other_msiexec_lines_and_bad_guids_stay_programs.

    #[test]
    fn empty_unterminated_and_oversized_lines_are_refused() {
        let too_long: Vec<u16> = vec![0x61; MAX_COMMAND_UNITS + 1];

        assert_eq!(
            parse(&wide(" \t ")),
            Err(FormatError::Invalid {
                format: FORMAT,
                field: "empty"
            })
        );
        assert_eq!(
            parse(&wide("\"\" /S")),
            Err(FormatError::Invalid {
                format: FORMAT,
                field: "program"
            })
        );
        assert_eq!(
            parse(&wide("  \"C:\\x\\a.exe /S")),
            Err(FormatError::Malformed {
                format: FORMAT,
                offset: 2
            })
        );
        assert!(matches!(
            parse(&too_long),
            Err(FormatError::TooLarge { size, .. }) if size == MAX_COMMAND_UNITS + 1
        ));
    } // End of fn empty_unterminated_and_oversized_lines_are_refused.

    #[test]
    fn unpaired_surrogates_survive_unchanged() {
        let mut units: Vec<u16> = wide("C:\\x");
        units.push(0xD800);
        units.extend(wide(".exe /a"));
        units.push(0xDC00);

        let parsed = parse(&units).unwrap();
        let ParsedCommand::Program(split) = parsed else {
            panic!("expected a program");
        }; // End of let-else split.

        assert_eq!(split.program.get(4), Some(&0xD800));
        assert_eq!(split.arguments.last(), Some(&0xDC00));
    } // End of fn unpaired_surrogates_survive_unchanged.
} // End of mod tests.
