//! Dry-run analysis of OS mechanisms (rule 3): the item's analysis command runs (through the
//! runner, or the elevated helper when the mechanism needs admin, with the reason shown
//! first), its output is kept for the user, and the reclaimable size is read when the tool
//! states it.
//!
//! DISM `/AnalyzeComponentStore` prints "Component Store Cleanup Recommended : Yes|No" and the
//! sizes of "Backups and Disabled Features" and "Cache and Temporary Data"; their sum is the
//! estimate (an upper bound: DISM does not promise to remove all of it). Output in another
//! language or without those lines leaves the estimate unknown.

use candor_os::{
    CancelToken, Elevation, Message, OsCommand, OsCommandRunner, SystemProgram, ToMessage,
};
use serde::{Deserialize, Serialize};

use super::error::ExecuteError;
use super::executor::ElevationNotice;
use super::mechanism::{ExchangeError, elevation_reason, exchange, mechanism_request};
use super::results::ElevationRecord;
use crate::cleaning::{ItemId, PlanAction, PlanHash, PlanItem};
use crate::elevation::{ElevatedOutcome, ElevatedResponse, ProtocolError};

/// The reclaimable size an analysis found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ReclaimEstimate {
    /// The tool stated sizes; this is their sum (an estimate, not a promise).
    Estimated {
        /// Bytes.
        bytes: u64,
    },
    /// The tool stated no size that could be read.
    Unknown,
} // End of enum ReclaimEstimate.

/// What DISM's component-store analysis says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismAnalysis {
    /// "Component Store Cleanup Recommended", when present.
    pub cleanup_recommended: Option<bool>,
    /// The reclaimable estimate.
    pub reclaimable: ReclaimEstimate,
} // End of struct DismAnalysis.

/// The dry-run analysis of one OS-mechanism item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MechanismAnalysis {
    /// The plan item.
    pub item: ItemId,
    /// The exact analysis command that ran (shown with the plan).
    pub command: OsCommand,
    /// The tool's exit code, when it ran.
    pub exit_code: Option<i32>,
    /// The tool's standard output, kept as bytes (console code page).
    pub output: Vec<u8>,
    /// Whether the tool recommends the cleanup, when it says so.
    pub cleanup_recommended: Option<bool>,
    /// The reclaimable size.
    pub reclaimable: ReclaimEstimate,
    /// The elevated operation and its shown reason, when admin was needed.
    pub elevation: Option<ElevationRecord>,
    /// Why the analysis could not run, when it failed.
    pub error: Option<Message>,
} // End of struct MechanismAnalysis.

/// What an analysis reads and calls.
pub struct AnalysisDeps<'a> {
    /// OS tools that need no admin.
    pub runner: &'a dyn OsCommandRunner,
    /// The one-shot elevated helper.
    pub elevation: &'a dyn Elevation,
    /// Shows each elevation reason first.
    pub notice: &'a mut dyn ElevationNotice,
    /// Cancellation.
    pub cancel: &'a CancelToken,
} // End of struct AnalysisDeps.

/// The output of one analysis run, before it is read.
struct RunOutput {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    error: Option<Message>,
} // End of struct RunOutput.

/// Runs `item`'s dry-run command and reads its result; `None` for an item that is not an OS
/// mechanism or has no dry-run command (its estimate stays the plan's).
///
/// `plan_hash` is the hash of the plan being reviewed (the helper refuses commands outside its
/// catalogue whatever the hash).
///
/// # Errors
///
/// [`ExecuteError::Cancelled`] when the run was cancelled.
pub fn analyze_mechanism(
    deps: &mut AnalysisDeps<'_>,
    plan_hash: PlanHash,
    item: &PlanItem,
) -> Result<Option<MechanismAnalysis>, ExecuteError> {
    let PlanAction::OsMechanism {
        dry_run: Some(command),
        needs_admin,
        ..
    } = &item.action
    else {
        return Ok(None);
    }; // End of let-else dry_run.

    let mut elevation: Option<ElevationRecord> = None;
    let output: RunOutput = if *needs_admin {
        let record: ElevationRecord = announce(deps, command.program, item.id);
        let request = mechanism_request(plan_hash, item.id, command);

        elevation = Some(record);
        elevated_output(exchange(deps.elevation, &request, deps.cancel))?
    } else {
        runner_output(deps.runner, command, deps.cancel)?
    }; // End of if needs_admin.

    Ok(Some(read_analysis(item.id, command, output, elevation)))
} // End of fn analyze_mechanism.

/// Shows and returns the reason for the elevated analysis.
fn announce(deps: &mut AnalysisDeps<'_>, program: SystemProgram, item: ItemId) -> ElevationRecord {
    let record = ElevationRecord {
        items: vec![item],
        program,
        reason: elevation_reason(program, 1),
    };

    deps.notice.before_elevation(&record);
    record
} // End of fn announce.

/// Runs the analysis through the runner.
fn runner_output(
    runner: &dyn OsCommandRunner,
    command: &OsCommand,
    cancel: &CancelToken,
) -> Result<RunOutput, ExecuteError> {
    match runner.run(command, cancel) {
        Ok(output) => Ok(RunOutput {
            exit_code: Some(output.exit_code),
            stdout: output.stdout,
            error: None,
        }),
        Err(error) if error.is_cancelled() => Err(ExecuteError::Cancelled),
        Err(error) => Ok(failed_output(error.to_message())),
    } // End of match run.
} // End of fn runner_output.

/// The analysis output from the helper's response.
fn elevated_output(
    exchanged: Result<ElevatedResponse, ExchangeError>,
) -> Result<RunOutput, ExecuteError> {
    match exchanged {
        Ok(response) => Ok(response_output(response)),
        Err(ExchangeError::Os(error)) if error.is_cancelled() => Err(ExecuteError::Cancelled),
        Err(ExchangeError::Os(error)) => Ok(failed_output(error.to_message())),
        Err(ExchangeError::Protocol(error)) => Ok(failed_output(error.to_message())),
    } // End of match exchanged.
} // End of fn elevated_output.

/// The output carried by a helper response.
fn response_output(response: ElevatedResponse) -> RunOutput {
    match response.outcome {
        ElevatedOutcome::Done { exit_code, stdout } => RunOutput {
            exit_code,
            stdout,
            error: None,
        },
        ElevatedOutcome::Refused { reason } => {
            failed_output(ProtocolError::Refused(reason).to_message())
        }
        ElevatedOutcome::Failed { .. } => {
            failed_output(Message::new("execute-error-elevated-failed"))
        }
    } // End of match outcome.
} // End of fn response_output.

/// An analysis that could not run.
fn failed_output(error: Message) -> RunOutput {
    RunOutput {
        exit_code: None,
        stdout: Vec::new(),
        error: Some(error),
    }
} // End of fn failed_output.

/// Reads the output into the analysis (DISM output is parsed; other tools keep it as is).
fn read_analysis(
    item: ItemId,
    command: &OsCommand,
    output: RunOutput,
    elevation: Option<ElevationRecord>,
) -> MechanismAnalysis {
    let is_dism = command.program == SystemProgram::Dism;
    let dism: DismAnalysis = if is_dism {
        parse_dism_analysis(&output.stdout)
    } else {
        DismAnalysis {
            cleanup_recommended: None,
            reclaimable: ReclaimEstimate::Unknown,
        }
    }; // End of if is_dism.

    MechanismAnalysis {
        item,
        command: command.clone(),
        exit_code: output.exit_code,
        output: output.stdout,
        cleanup_recommended: dism.cleanup_recommended,
        reclaimable: dism.reclaimable,
        elevation,
        error: output.error,
    }
} // End of fn read_analysis.

/// Label of the recommendation line.
const RECOMMENDED_LABEL: &str = "Component Store Cleanup Recommended";

/// Labels of the size lines whose sum is the reclaimable estimate.
const RECLAIMABLE_LABELS: [&str; 2] = ["Backups and Disabled Features", "Cache and Temporary Data"];

/// Reads DISM `/AnalyzeComponentStore` output (English labels; anything else is unknown).
#[must_use]
pub fn parse_dism_analysis(stdout: &[u8]) -> DismAnalysis {
    // DISM writes ASCII labels and digits; a lossy view is only used to find them.
    let text = String::from_utf8_lossy(stdout);
    let mut cleanup_recommended: Option<bool> = None;
    let mut reclaimable: Option<u64> = None;

    for line in text.lines() {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        }; // End of let-else split_once.
        let label: &str = label.trim();
        let value: &str = value.trim();
        let is_recommendation = label.eq_ignore_ascii_case(RECOMMENDED_LABEL);
        let is_reclaimable = RECLAIMABLE_LABELS
            .iter()
            .any(|known| label.eq_ignore_ascii_case(known));

        if is_recommendation {
            cleanup_recommended = parse_yes_no(value);
        } else if is_reclaimable {
            reclaimable = add_size(reclaimable, parse_size(value));
        } // End of if is_recommendation.
    } // End of for line.

    let reclaimable: ReclaimEstimate = match reclaimable {
        Some(bytes) => ReclaimEstimate::Estimated { bytes },
        None => ReclaimEstimate::Unknown,
    }; // End of match reclaimable.

    DismAnalysis {
        cleanup_recommended,
        reclaimable,
    }
} // End of fn parse_dism_analysis.

/// "Yes" or "No".
fn parse_yes_no(value: &str) -> Option<bool> {
    let is_yes = value.eq_ignore_ascii_case("yes");
    let is_no = value.eq_ignore_ascii_case("no");

    if is_yes {
        Some(true)
    } else if is_no {
        Some(false)
    } else {
        None
    } // End of if is_yes.
} // End of fn parse_yes_no.

/// Adds a parsed size to the running total; an unreadable size keeps the total unknown only
/// when nothing was read yet.
fn add_size(total: Option<u64>, size: Option<u64>) -> Option<u64> {
    match (total, size) {
        (Some(sum), Some(bytes)) => Some(sum.saturating_add(bytes)),
        (None, Some(bytes)) => Some(bytes),
        (sum, None) => sum,
    } // End of match total, size.
} // End of fn add_size.

/// Most fraction digits read from a size ("1.895 GB").
const MAX_FRACTION_DIGITS: usize = 3;

/// A DISM size such as "1.89 GB", "512,5 MB" or "0 bytes" (units are powers of 1024).
fn parse_size(value: &str) -> Option<u64> {
    let (number, unit) = value.split_once(char::is_whitespace)?;
    let multiplier: u64 = unit_multiplier(unit.trim())?;
    let (whole, fraction) = number.split_once(['.', ',']).unwrap_or((number, ""));
    let whole: u64 = whole.parse().ok()?;
    let whole_bytes: u64 = whole.checked_mul(multiplier)?;
    let fraction_bytes: u64 = fraction_bytes(fraction, multiplier)?;

    whole_bytes.checked_add(fraction_bytes)
} // End of fn parse_size.

/// Bytes of the fraction digits (at most [`MAX_FRACTION_DIGITS`] are read).
fn fraction_bytes(fraction: &str, multiplier: u64) -> Option<u64> {
    let digits: String = fraction.chars().take(MAX_FRACTION_DIGITS).collect();
    let has_digits = !digits.is_empty();

    if !has_digits {
        return Some(0);
    } // End of if not has_digits.

    let numerator: u64 = digits.parse().ok()?;
    let exponent: u32 = u32::try_from(digits.len()).ok()?;
    let denominator: u64 = 10_u64.checked_pow(exponent)?;

    numerator.checked_mul(multiplier)?.checked_div(denominator)
} // End of fn fraction_bytes.

/// The byte multiplier of a DISM unit.
fn unit_multiplier(unit: &str) -> Option<u64> {
    let unit: String = unit.to_ascii_lowercase();

    match unit.as_str() {
        "bytes" | "byte" | "b" => Some(1),
        "kb" => Some(1 << 10),
        "mb" => Some(1 << 20),
        "gb" => Some(1 << 30),
        "tb" => Some(1 << 40),
        _ => None,
    } // End of match unit.
} // End of fn unit_multiplier.

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\r\nDeployment Image Servicing and Management tool\r\n\
        Component Store (WinSxS) information:\r\n\r\n\
        Windows Explorer Reported Size of Component Store : 7.94 GB\r\n\r\n\
        Actual Size of Component Store : 7.71 GB\r\n\r\n\
        \x20   Shared with Windows : 5.81 GB\r\n\
        \x20   Backups and Disabled Features : 1.89 GB\r\n\
        \x20   Cache and Temporary Data :  512 MB\r\n\r\n\
        Date of Last Cleanup : 2026-05-11 10:11:22\r\n\r\n\
        Number of Reclaimable Packages : 3\r\n\
        Component Store Cleanup Recommended : Yes\r\n";

    #[test]
    fn dism_output_gives_recommendation_and_estimate() {
        let analysis: DismAnalysis = parse_dism_analysis(SAMPLE.as_bytes());
        let expected: u64 = (1 << 30) + (89 * (1_u64 << 30)) / 100 + 512 * (1 << 20);

        assert_eq!(analysis.cleanup_recommended, Some(true));
        assert_eq!(
            analysis.reclaimable,
            ReclaimEstimate::Estimated { bytes: expected }
        );
    } // End of fn dism_output_gives_recommendation_and_estimate.

    #[test]
    fn output_without_the_lines_is_unknown() {
        let analysis: DismAnalysis = parse_dism_analysis(b"Komponentenspeicher : Ja\r\n");

        assert_eq!(analysis.cleanup_recommended, None);
        assert_eq!(analysis.reclaimable, ReclaimEstimate::Unknown);
    } // End of fn output_without_the_lines_is_unknown.

    #[test]
    fn sizes_parse_with_either_decimal_separator() {
        assert_eq!(parse_size("0 bytes"), Some(0));
        assert_eq!(parse_size("1,5 KB"), Some(1536));
        assert_eq!(parse_size("2 PB"), None);
        assert_eq!(parse_size("x GB"), None);
    } // End of fn sizes_parse_with_either_decimal_separator.
} // End of mod tests.
