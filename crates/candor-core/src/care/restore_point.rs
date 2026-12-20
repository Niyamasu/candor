//! The restore-point offer before Advanced actions ("Features you did not list"): at most one
//! per 24 hours, created with `Checkpoint-Computer` through the command runner, skipped and
//! reported when Windows refuses it, and always run before, never after, the first Advanced
//! item.
//!
//! `Checkpoint-Computer` works only on client Windows, at most once per 24 hours, and its
//! documentation asks for an elevated session; the executor therefore sends it through the
//! elevated helper when the user allowed admin, and otherwise runs it directly, where Windows
//! refuses it for a standard user and the refusal is reported.

use std::ffi::OsString;

use candor_os::{CancelToken, CommandOutput, FileTime, OsCommand, OsCommandRunner, SystemProgram};
use serde::{Deserialize, Serialize};

use super::error::CareError;
use super::plan::{CarePlan, RestorePointOffer};

/// 24 hours in FILETIME ticks.
pub const RESTORE_POINT_INTERVAL_TICKS: u64 = 24 * 60 * 60 * 10_000_000;

/// The PowerShell command text that creates the restore point (fixed; no user input).
///
/// `Checkpoint-Computer` only writes a warning and exits 0 when Windows already holds a
/// restore point from the last 24 hours (from any source: Windows Update, an installer), so
/// `-WarningAction Stop` and `$ErrorActionPreference='Stop'` turn every warning and error
/// into a non-zero exit, which Candor reports as refused (Advanced items are then skipped).
pub const RESTORE_POINT_SCRIPT: &str = "$ErrorActionPreference='Stop'; Checkpoint-Computer \
                                        -Description 'Candor' -RestorePointType \
                                        'MODIFY_SETTINGS' -WarningAction Stop";

/// The Windows PowerShell switches placed before the script.
const POWERSHELL_SWITCHES: [&str; 3] = ["-NoProfile", "-NonInteractive", "-Command"];

/// What happened when a restore point was requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum RestorePointOutcome {
    /// Windows created it.
    Created,
    /// Windows refused it (System Protection off, frequency limit, server edition, no admin);
    /// the plan goes on only as the user chose, and the refusal is reported.
    Refused {
        /// The tool's exit code.
        exit_code: i32,
    },
} // End of enum RestorePointOutcome.

/// The offer for `plan`: `NotNeeded` without Advanced items, `SkippedRecent` when the last
/// attempt is less than 24 hours before `now`, else `Offered`. A last attempt later than `now`
/// (a clock set back) also counts as recent, so a changed clock never yields a second offer.
#[must_use]
pub fn decide_offer(
    plan: &CarePlan,
    last_attempt: Option<FileTime>,
    now: FileTime,
) -> RestorePointOffer {
    let has_advanced = plan.has_advanced();
    let recent_attempt: Option<FileTime> = last_attempt.filter(|attempt| is_recent(*attempt, now));

    match (has_advanced, recent_attempt) {
        (false, _) => RestorePointOffer::NotNeeded,
        (true, Some(last_attempt)) => RestorePointOffer::SkippedRecent { last_attempt },
        (true, None) => RestorePointOffer::Offered,
    } // End of match (has_advanced, recent_attempt).
} // End of fn decide_offer.

/// True when `attempt` is less than [`RESTORE_POINT_INTERVAL_TICKS`] before `now`, or after it.
fn is_recent(attempt: FileTime, now: FileTime) -> bool {
    let elapsed: Option<u64> = now.0.checked_sub(attempt.0);

    elapsed.is_none_or(|ticks| ticks < RESTORE_POINT_INTERVAL_TICKS)
} // End of fn is_recent.

/// The exact `Checkpoint-Computer` command: Windows PowerShell with `-NoProfile
/// -NonInteractive -Command` and [`RESTORE_POINT_SCRIPT`] (also an entry of the elevated
/// catalogue).
#[must_use]
pub fn restore_point_command() -> OsCommand {
    let args: Vec<OsString> = POWERSHELL_SWITCHES
        .iter()
        .chain([&RESTORE_POINT_SCRIPT])
        .map(OsString::from)
        .collect();

    OsCommand {
        program: SystemProgram::WindowsPowerShell,
        args,
    }
} // End of fn restore_point_command.

/// Requests a restore point through `runner` (direct or the elevated helper's adapter).
///
/// # Errors
///
/// [`CareError::Os`] when the tool cannot start or the run was cancelled; a refusal (any
/// non-zero exit code) is [`RestorePointOutcome::Refused`].
pub fn create_restore_point(
    runner: &dyn OsCommandRunner,
    cancel: &CancelToken,
) -> Result<RestorePointOutcome, CareError> {
    let command: OsCommand = restore_point_command();
    let output: CommandOutput = runner.run(&command, cancel)?;

    Ok(outcome_of(output.exit_code))
} // End of fn create_restore_point.

/// The outcome of the tool's exit code.
fn outcome_of(exit_code: i32) -> RestorePointOutcome {
    let is_created = exit_code == 0;

    if is_created {
        RestorePointOutcome::Created
    } else {
        RestorePointOutcome::Refused { exit_code }
    } // End of if is_created.
} // End of fn outcome_of.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_means_less_than_a_day_or_in_the_future() {
        let now = FileTime(RESTORE_POINT_INTERVAL_TICKS * 3);

        assert!(is_recent(FileTime(now.0 - 1), now));
        assert!(is_recent(FileTime(now.0 + 1), now));
        assert!(!is_recent(
            FileTime(now.0 - RESTORE_POINT_INTERVAL_TICKS),
            now
        ));
    } // End of fn recent_means_less_than_a_day_or_in_the_future.

    #[test]
    fn command_is_the_fixed_powershell_line() {
        let command: OsCommand = restore_point_command();
        let texts: Vec<&str> = command.args.iter().filter_map(|arg| arg.to_str()).collect();

        assert_eq!(command.program, SystemProgram::WindowsPowerShell);
        assert_eq!(
            texts,
            [
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                RESTORE_POINT_SCRIPT
            ]
        );
    } // End of fn command_is_the_fixed_powershell_line.
} // End of mod tests.
