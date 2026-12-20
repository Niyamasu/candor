//! Parsing the text of two OS tools, report only: `fsutil behavior query DisableDeleteNotify`
//! (is Windows sending TRIM?) and `manage-bde -status` (BitLocker state per volume).
//!
//! Both read only language-neutral tokens or the English labels; anything else is Unknown, a
//! stated limit (localized output), never a guess. Output bytes are decoded as UTF-16LE when
//! they carry a byte-order mark or look like UTF-16, else as ASCII-compatible text.

use serde::{Deserialize, Serialize};

/// The value name `fsutil` prints in every language.
const DISABLE_DELETE_NOTIFY: &str = "DisableDeleteNotify";

/// Whether Windows sends TRIM for one file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrimState {
    /// `DisableDeleteNotify = 0`: Windows sends TRIM.
    Enabled,
    /// `DisableDeleteNotify = 1`: Windows does not send TRIM.
    Disabled,
    /// No value line found (not set, localized or unexpected output).
    Unknown,
} // End of enum TrimState.

/// The OS TRIM setting for NTFS and ReFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrimSetting {
    /// NTFS (or the single value of older Windows versions).
    pub ntfs: TrimState,
    /// ReFS.
    pub refs: TrimState,
} // End of struct TrimSetting.

/// Parses `fsutil behavior query DisableDeleteNotify` output.
///
/// A line holding `DisableDeleteNotify` and a `= 0` or `= 1` token sets the state of the file
/// system named before it (`NTFS` or `ReFS`; no name means NTFS, as older Windows prints it).
/// Any other output leaves the state Unknown.
#[must_use]
pub fn parse_trim_setting(output: &[u8]) -> TrimSetting {
    let text: String = decode_output(output);
    let mut setting = TrimSetting {
        ntfs: TrimState::Unknown,
        refs: TrimState::Unknown,
    };

    for line in text.lines() {
        let Some((before, after)) = line.split_once(DISABLE_DELETE_NOTIFY) else {
            continue;
        }; // End of let-else value line.

        let state: TrimState = value_state(after);
        let is_refs = before.to_ascii_lowercase().contains("refs");

        if is_refs {
            setting.refs = state;
        } else {
            setting.ntfs = state;
        } // End of if is_refs.
    } // End of for line.

    setting
} // End of fn parse_trim_setting.

/// The state of the text after the value name: `= 0` or `= 1` (spaces allowed).
fn value_state(after: &str) -> TrimState {
    let Some(value) = after.trim_start().strip_prefix('=') else {
        return TrimState::Unknown;
    }; // End of let-else value.
    let digit: Option<char> = value.trim_start().chars().next();
    let is_alone = value
        .trim_start()
        .chars()
        .nth(1)
        .is_none_or(|next| !next.is_ascii_digit());

    match (digit, is_alone) {
        (Some('0'), true) => TrimState::Enabled,
        (Some('1'), true) => TrimState::Disabled,
        _ => TrimState::Unknown,
    } // End of match digit.
} // End of fn value_state.

/// BitLocker protection of one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtectionState {
    /// `Protection On`.
    On,
    /// `Protection Off`.
    Off,
    /// Any other text, or the label was not found.
    Unknown,
} // End of enum ProtectionState.

/// One volume of `manage-bde -status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitLockerVolume {
    /// The volume as printed, such as `C:`.
    pub volume: String,
    /// `Conversion Status`, as printed.
    pub conversion: Option<String>,
    /// `Percentage Encrypted`, as printed.
    pub percentage_encrypted: Option<String>,
    /// `Encryption Method`, as printed.
    pub encryption_method: Option<String>,
    /// `Protection Status`.
    pub protection: ProtectionState,
    /// `Lock Status`, as printed.
    pub lock: Option<String>,
} // End of struct BitLockerVolume.

/// Why the BitLocker status is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BitLockerUnknownReason {
    /// The tool exited with an error (often: administrator rights needed).
    ToolFailed,
    /// No volume section with English labels was found (localized or unexpected output).
    Unrecognized,
    /// The tool could not be started.
    NotRun,
} // End of enum BitLockerUnknownReason.

/// The BitLocker state, report only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum BitLockerStatus {
    /// One entry per volume.
    Volumes {
        /// The volumes.
        volumes: Vec<BitLockerVolume>,
    },
    /// Not known.
    Unknown {
        /// Why.
        reason: BitLockerUnknownReason,
        /// The tool's exit code, when it ran.
        exit_code: Option<i32>,
    },
} // End of enum BitLockerStatus.

/// Parses `manage-bde -status` output (report only; nothing is ever changed).
///
/// A non-zero `exit_code` is [`BitLockerUnknownReason::ToolFailed`]; output with no
/// `Volume X:` section holding an English label is [`BitLockerUnknownReason::Unrecognized`].
#[must_use]
pub fn parse_bitlocker_status(output: &[u8], exit_code: i32) -> BitLockerStatus {
    'done: {
        let has_failed = exit_code != 0;

        if has_failed {
            break 'done BitLockerStatus::Unknown {
                reason: BitLockerUnknownReason::ToolFailed,
                exit_code: Some(exit_code),
            };
        } // End of if has_failed.

        let text: String = decode_output(output);
        let volumes: Vec<BitLockerVolume> = volume_sections(&text);
        let is_recognized = volumes.iter().any(has_any_label);

        if !is_recognized {
            break 'done BitLockerStatus::Unknown {
                reason: BitLockerUnknownReason::Unrecognized,
                exit_code: Some(exit_code),
            };
        } // End of if not is_recognized.

        BitLockerStatus::Volumes { volumes }
    } // End of block 'done.
} // End of fn parse_bitlocker_status.

/// True when at least one English label was read for the volume.
fn has_any_label(volume: &BitLockerVolume) -> bool {
    let has_text = volume.conversion.is_some()
        || volume.percentage_encrypted.is_some()
        || volume.encryption_method.is_some()
        || volume.lock.is_some();
    let has_protection = volume.protection != ProtectionState::Unknown;

    has_text || has_protection
} // End of fn has_any_label.

/// Splits the text into `Volume X:` sections and reads their labels.
fn volume_sections(text: &str) -> Vec<BitLockerVolume> {
    let mut volumes: Vec<BitLockerVolume> = Vec::new();

    for line in text.lines() {
        let trimmed: &str = line.trim();

        if let Some(volume) = volume_header(trimmed) {
            volumes.push(BitLockerVolume {
                volume,
                conversion: None,
                percentage_encrypted: None,
                encryption_method: None,
                protection: ProtectionState::Unknown,
                lock: None,
            });
            continue;
        } // End of if let volume header.

        if let Some(current) = volumes.last_mut() {
            apply_label(current, trimmed);
        } // End of if let current.
    } // End of for line.

    volumes
} // End of fn volume_sections.

/// The volume of a `Volume X: [label]` line.
fn volume_header(line: &str) -> Option<String> {
    let rest: &str = line.strip_prefix("Volume ")?;
    let letter: char = rest.chars().next()?;
    let has_colon = rest.chars().nth(1) == Some(':');
    let is_letter = letter.is_ascii_alphabetic();

    (is_letter && has_colon).then(|| format!("{}:", letter.to_ascii_uppercase()))
} // End of fn volume_header.

/// Reads one `Label: value` line into `volume`.
fn apply_label(volume: &mut BitLockerVolume, line: &str) {
    let Some((label, value)) = line.split_once(':') else {
        return;
    }; // End of let-else label.
    let value: String = value.trim().to_owned();

    match label.trim() {
        "Conversion Status" => volume.conversion = Some(value),
        "Percentage Encrypted" => volume.percentage_encrypted = Some(value),
        "Encryption Method" => volume.encryption_method = Some(value),
        "Lock Status" => volume.lock = Some(value),
        "Protection Status" => volume.protection = protection_of(&value),
        _ => {}
    } // End of match label.
} // End of fn apply_label.

/// The protection state of a `Protection Status` value.
fn protection_of(value: &str) -> ProtectionState {
    match value {
        "Protection On" => ProtectionState::On,
        "Protection Off" => ProtectionState::Off,
        _ => ProtectionState::Unknown,
    } // End of match value.
} // End of fn protection_of.

/// Decodes tool output: UTF-16LE with a BOM or with a zero high byte on most ASCII units,
/// else bytes as UTF-8 (invalid bytes replaced; only ASCII tokens are read).
pub(crate) fn decode_output(output: &[u8]) -> String {
    let has_bom = output.starts_with(&[0xFF, 0xFE]);
    let body: &[u8] = if has_bom {
        output.get(2..).unwrap_or_default()
    } else {
        output
    }; // End of if has_bom.
    let is_utf16 = has_bom || looks_like_utf16(body);

    if is_utf16 {
        let (pairs, _odd_byte) = body.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();

        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(body).into_owned()
    } // End of if is_utf16.
} // End of fn decode_output.

/// True when at least half of the odd bytes are zero (ASCII text written as UTF-16LE).
fn looks_like_utf16(bytes: &[u8]) -> bool {
    let odd: usize = bytes.len() / 2;
    let zero_odd: usize = bytes
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|byte| **byte == 0)
        .count();
    let has_pairs = odd > 0;

    has_pairs && zero_odd * 2 >= odd
} // End of fn looks_like_utf16.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_values_need_a_lone_zero_or_one() {
        assert_eq!(value_state(" = 0  (Allowed)"), TrimState::Enabled);
        assert_eq!(value_state("=1"), TrimState::Disabled);
        assert_eq!(value_state(" = 10"), TrimState::Unknown);
        assert_eq!(value_state(" is not currently set"), TrimState::Unknown);
    } // End of fn trim_values_need_a_lone_zero_or_one.

    #[test]
    fn utf16_output_is_decoded() {
        let bytes: Vec<u8> = "NTFS DisableDeleteNotify = 1"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();

        assert_eq!(parse_trim_setting(&bytes).ntfs, TrimState::Disabled);
    } // End of fn utf16_output_is_decoded.

    #[test]
    fn volume_headers_need_a_letter_and_colon() {
        assert_eq!(volume_header("Volume C: [Windows]").as_deref(), Some("C:"));
        assert_eq!(volume_header("Volume 1"), None);
        assert_eq!(volume_header("Volumes"), None);
    } // End of fn volume_headers_need_a_letter_and_colon.
} // End of mod tests.
