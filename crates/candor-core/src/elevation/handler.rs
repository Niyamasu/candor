//! The elevated helper's request handler: decode with limits, re-check every guard itself, then
//! perform the one operation.
//!
//! Order of checks (each refusal happens before any side effect):
//! 1. the pipe peer is the expected process ([`PeerCheck`]);
//! 2. the request decodes within [`super::MAX_REQUEST_BYTES`], with the supported version and only
//!    known operations and fields;
//! 3. per operation: the command is in the fixed catalogue; the Disk Cleanup handlers come from
//!    the fixed table under the fixed profile and none of their rules is excluded; a security
//!    target is identified by handle (no reparse point followed), is outside the protected
//!    areas and the exclusion list (requested and final path), and its file key equals the
//!    request's; the writer then acts on that path only and re-checks the key on its own handle;
//!    a service start type or task state is re-read and written only while it still equals the
//!    request's expected value (drift is refused), then read back.
//!
//! Service, task and boot-event operations need [`CareStores`]; [`handle_request`] has none and
//! refuses them as unknown operations, [`handle_request_with_care`] performs them.
//!
//! The handler never panics and always returns a response, so the helper can always answer.

use std::collections::BTreeSet;
use std::path::Path;

use candor_os::{
    BootEvent, CancelToken, CommandOutput, FileIdentity, FileIdentityInfo, FileKey,
    OsCommandRunner, OsError, ServiceStartConfig, ServiceStartType, ServiceStore, StartupStore,
    TaskPath, TaskState, TaskStore, WideText,
};

use super::catalogue::{
    DISK_CLEANUP_PROFILE, STATE_FLAGS_SELECTED, disk_cleanup_command, disk_cleanup_rule, is_allowed,
};
use super::protocol::{
    ElevatedOperation, ElevatedOutcome, ElevatedRequest, ElevatedResponse,
    MAX_REQUESTED_BOOT_EVENTS, MAX_SERVICE_NAME_UNITS, MAX_TASK_PATH_UNITS, PROTOCOL_VERSION,
    ProtocolError, RefusalReason, decode_request, encode_boot_events,
};
use crate::cleaning::{ExclusionList, ExclusionQuery, ProtectedPaths};

/// The most standard-output bytes a response carries. JSON writes each byte as up to four
/// characters, so this keeps a response well under `MAX_RESPONSE_BYTES`.
pub const MAX_STDOUT_IN_RESPONSE: usize = 128 * 1024;

/// The rule id used for exclusion checks of a security restore, which no rule produced.
const RESTORE_RULE_ID: &str = "candor.restore-security";

/// The `StateFlagsNNNN` values under the Disk Cleanup handler keys (`HKLM\...\VolumeCaches` in
/// the helper; a test key in tests).
pub trait StateFlagsStore: Send + Sync {
    /// The handler key names present on this machine.
    ///
    /// # Errors
    ///
    /// [`OsError`] when the keys cannot be listed.
    fn handler_names(&self) -> Result<Vec<String>, OsError>;

    /// The value of `value_name` under `handler`, or `None` when it is not set.
    ///
    /// # Errors
    ///
    /// [`OsError`] when the value cannot be read.
    fn read(&self, handler: &str, value_name: &str) -> Result<Option<u32>, OsError>;

    /// Sets `value_name` under `handler` to `value` (a `REG_DWORD`).
    ///
    /// # Errors
    ///
    /// [`OsError`] when the value cannot be written.
    fn write(&self, handler: &str, value_name: &str, value: u32) -> Result<(), OsError>;

    /// Removes `value_name` under `handler`; removing an absent value succeeds.
    ///
    /// # Errors
    ///
    /// [`OsError`] when the value cannot be removed.
    fn remove(&self, handler: &str, value_name: &str) -> Result<(), OsError>;
} // End of trait StateFlagsStore.

/// Writes an owner, group, DACL or SACL that needs privileges.
pub trait SecurityWriter: Send + Sync {
    /// Opens `path` without following a reparse point, checks on that handle that its key is
    /// `expected_key`, and applies the parts present in `sddl` through the same handle.
    ///
    /// # Errors
    ///
    /// [`OsError`]: kind `InvalidData` for a key mismatch or a bad SDDL, else the OS failure.
    fn apply_sddl(&self, path: &Path, expected_key: FileKey, sddl: &str) -> Result<(), OsError>;
} // End of trait SecurityWriter.

/// The result of the helper's check that its pipe peer is the expected process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCheck {
    /// The peer is the expected process.
    Verified,
    /// The peer is another process.
    WrongPeer,
} // End of enum PeerCheck.

/// What the handler needs; every policy is reloaded by the helper itself.
pub struct HelperDeps<'a> {
    /// Identifies targets by handle without following reparse points.
    pub identity: &'a dyn FileIdentity,
    /// The exclusion list, reloaded from disk by the helper.
    pub exclusions: &'a ExclusionList,
    /// The protected-path policy, resolved by the helper.
    pub protected: &'a ProtectedPaths,
    /// Runs catalogue commands.
    pub runner: &'a dyn OsCommandRunner,
    /// The Disk Cleanup selection values.
    pub state_flags: &'a dyn StateFlagsStore,
    /// Writes privileged security.
    pub security: &'a dyn SecurityWriter,
    /// The pipe peer check.
    pub peer: PeerCheck,
    /// Stops a running command.
    pub cancel: &'a CancelToken,
} // End of struct HelperDeps.

/// The service, task and startup stores of the care operations (parts D and F), opened by the
/// helper itself.
pub struct CareStores<'a> {
    /// Service start configurations.
    pub services: &'a dyn ServiceStore,
    /// Scheduled-task states.
    pub tasks: &'a dyn TaskStore,
    /// Boot events.
    pub startup: &'a dyn StartupStore,
} // End of struct CareStores.

/// Handles one request and returns the one response; care operations are refused (no
/// [`CareStores`]).
#[must_use]
pub fn handle_request(bytes: &[u8], deps: &HelperDeps<'_>) -> ElevatedResponse {
    handle_request_with_care(bytes, deps, None)
} // End of fn handle_request.

/// Handles one request with the care stores available and returns the one response.
#[must_use]
pub fn handle_request_with_care(
    bytes: &[u8],
    deps: &HelperDeps<'_>,
    care: Option<&CareStores<'_>>,
) -> ElevatedResponse {
    let outcome: ElevatedOutcome = outcome_of(bytes, deps, care);

    response(outcome)
} // End of fn handle_request_with_care.

/// The response carrying `outcome`.
#[must_use]
pub fn response(outcome: ElevatedOutcome) -> ElevatedResponse {
    ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome,
    }
} // End of fn response.

/// The refusal response for `reason` (also used by the helper when a frame is oversized).
#[must_use]
pub fn refusal(reason: RefusalReason) -> ElevatedResponse {
    response(ElevatedOutcome::Refused { reason })
} // End of fn refusal.

/// Checks the peer, decodes, then dispatches.
fn outcome_of(
    bytes: &[u8],
    deps: &HelperDeps<'_>,
    care: Option<&CareStores<'_>>,
) -> ElevatedOutcome {
    let is_wrong_peer = deps.peer == PeerCheck::WrongPeer;

    'done: {
        if is_wrong_peer {
            break 'done refused(RefusalReason::WrongClient);
        } // End of if is_wrong_peer.

        let request: ElevatedRequest = match decode_request(bytes) {
            Ok(request) => request,
            Err(error) => break 'done refused(refusal_reason(&error)),
        }; // End of match decode_request.

        perform(&request.operation, deps, care)
    } // End of block 'done.
} // End of fn outcome_of.

/// The refusal reason of a decoding failure (the helper answers a request it cannot decode
/// without loading any policy).
#[must_use]
pub fn refusal_reason(error: &ProtocolError) -> RefusalReason {
    match error {
        ProtocolError::Oversized { .. } => RefusalReason::Oversized,
        ProtocolError::Invalid(_) => RefusalReason::UnknownOperation,
        ProtocolError::BadSchemaVersion(_) => RefusalReason::BadSchemaVersion,
        ProtocolError::Refused(reason) => *reason,
    } // End of match error.
} // End of fn refusal_reason.

/// A refusal outcome.
fn refused(reason: RefusalReason) -> ElevatedOutcome {
    ElevatedOutcome::Refused { reason }
} // End of fn refused.

/// A failure outcome carrying the OS code.
fn failed(error: &OsError) -> ElevatedOutcome {
    ElevatedOutcome::Failed {
        os_code: error.code(),
    }
} // End of fn failed.

/// Performs one decoded operation.
fn perform(
    operation: &ElevatedOperation,
    deps: &HelperDeps<'_>,
    care: Option<&CareStores<'_>>,
) -> ElevatedOutcome {
    match operation {
        ElevatedOperation::RunOsMechanism { command, .. } => run_mechanism(command, deps),
        ElevatedOperation::RunDiskCleanup {
            handlers, profile, ..
        } => run_disk_cleanup(handlers, *profile, deps),
        ElevatedOperation::RestoreSecurity {
            path,
            file_key,
            sddl,
        } => restore_security(path, *file_key, sddl, deps),
        ElevatedOperation::SetServiceStart {
            service,
            expected,
            new,
            ..
        } => with_care(care, |stores| {
            set_service_start(stores.services, service, *expected, *new)
        }),
        ElevatedOperation::SetTaskState {
            task,
            expected,
            new,
            ..
        } => with_care(care, |stores| {
            set_task_state(stores.tasks, task, *expected, *new)
        }),
        ElevatedOperation::ReadBootEvents { max_events } => with_care(care, |stores| {
            read_boot_events(stores.startup, *max_events, deps.cancel)
        }),
        // The recovery operations are served by the helper's own session loop
        // (`candor-elevated` streams), never by this one-shot handler.
        ElevatedOperation::ServeBlockReads { .. }
        | ElevatedOperation::ListShadowCopies
        | ElevatedOperation::CopyFromShadowCopy { .. }
        | ElevatedOperation::ScanMft { .. } => refused(RefusalReason::UnknownOperation),
    } // End of match operation.
} // End of fn perform.

/// Runs `operation` with the care stores, or refuses it when the helper has none.
fn with_care<F>(care: Option<&CareStores<'_>>, operation: F) -> ElevatedOutcome
where
    F: FnOnce(&CareStores<'_>) -> ElevatedOutcome,
{
    match care {
        Some(stores) => operation(stores),
        None => refused(RefusalReason::UnknownOperation),
    } // End of match care.
} // End of fn with_care.

/// True when `text` is empty or longer than `limit` UTF-16 units.
fn is_out_of_range(text: &WideText, limit: usize) -> bool {
    let length: usize = text.units().len();

    length == 0 || length > limit
} // End of fn is_out_of_range.

/// True for the start types of boot and system drivers, which Candor never sets nor changes
/// away from (a wrong value can leave Windows unable to start).
fn is_driver_start(config: ServiceStartConfig) -> bool {
    matches!(
        config.start_type,
        ServiceStartType::Boot | ServiceStartType::System
    )
} // End of fn is_driver_start.

/// Re-reads the service's configuration, writes `new` only while it equals `expected`, then
/// reads it back. A boot or system start type, current, expected or new, is refused before
/// anything is written.
fn set_service_start(
    services: &dyn ServiceStore,
    service: &WideText,
    expected: ServiceStartConfig,
    new: ServiceStartConfig,
) -> ElevatedOutcome {
    'done: {
        let is_bad_name = is_out_of_range(service, MAX_SERVICE_NAME_UNITS);

        let names_driver_start = is_driver_start(expected) || is_driver_start(new);

        let is_out_of_range = is_bad_name || names_driver_start;

        if is_out_of_range {
            break 'done refused(RefusalReason::OutOfRange);
        } // End of if is_out_of_range.

        let current: ServiceStartConfig = match services.start_config(service) {
            Ok(current) => current,
            Err(error) => break 'done failed(&error),
        }; // End of match start_config.
        let is_driver_now = is_driver_start(current);

        if is_driver_now {
            break 'done refused(RefusalReason::OutOfRange);
        } // End of if is_driver_now.

        let has_drifted = current != expected;

        if has_drifted {
            break 'done refused(RefusalReason::Drifted);
        } // End of if has_drifted.

        if let Err(error) = services.set_start_config(service, new) {
            break 'done failed(&error);
        } // End of if let error.

        let read_back: Result<ServiceStartConfig, OsError> = services.start_config(service);

        verified(read_back, &new)
    } // End of block 'done.
} // End of fn set_service_start.

/// Re-reads the task's state, writes `new` only while it equals `expected`, then reads it back.
fn set_task_state(
    tasks: &dyn TaskStore,
    task: &TaskPath,
    expected: TaskState,
    new: TaskState,
) -> ElevatedOutcome {
    'done: {
        let is_bad_path = is_out_of_range(&task.0, MAX_TASK_PATH_UNITS);

        if is_bad_path {
            break 'done refused(RefusalReason::OutOfRange);
        } // End of if is_bad_path.

        let current: TaskState = match tasks.state(task) {
            Ok(current) => current,
            Err(error) => break 'done failed(&error),
        }; // End of match state.
        let has_drifted = current != expected;

        if has_drifted {
            break 'done refused(RefusalReason::Drifted);
        } // End of if has_drifted.

        if let Err(error) = tasks.set_state(task, new) {
            break 'done failed(&error);
        } // End of if let error.

        let read_back: Result<TaskState, OsError> = tasks.state(task);

        verified(read_back, &new)
    } // End of block 'done.
} // End of fn set_task_state.

/// `Done` when the value read back equals `new`, else `Failed` (the write did not hold).
fn verified<T: PartialEq>(read_back: Result<T, OsError>, new: &T) -> ElevatedOutcome {
    match read_back {
        Ok(value) if value == *new => ElevatedOutcome::Done {
            exit_code: None,
            stdout: Vec::new(),
        },
        Ok(_) => ElevatedOutcome::Failed { os_code: None },
        Err(error) => failed(&error),
    } // End of match read_back.
} // End of fn verified.

/// Reads up to `max_events` boot events and returns them as JSON in the `Done` output.
fn read_boot_events(
    startup: &dyn StartupStore,
    max_events: u32,
    cancel: &CancelToken,
) -> ElevatedOutcome {
    let is_in_range = (1..=MAX_REQUESTED_BOOT_EVENTS).contains(&max_events);
    let count: Option<usize> = usize::try_from(max_events).ok().filter(|_| is_in_range);

    'done: {
        let Some(count) = count else {
            break 'done refused(RefusalReason::OutOfRange);
        }; // End of let-else count.
        let events: Vec<BootEvent> = match startup.boot_events(count, cancel) {
            Ok(events) => events,
            Err(error) => break 'done failed(&error),
        }; // End of match boot_events.

        match encode_boot_events(&events) {
            Ok(stdout) => ElevatedOutcome::Done {
                exit_code: None,
                stdout,
            },
            Err(_) => ElevatedOutcome::Failed { os_code: None },
        } // End of match encode_boot_events.
    } // End of block 'done.
} // End of fn read_boot_events.

/// Runs one catalogue command.
fn run_mechanism(command: &candor_os::OsCommand, deps: &HelperDeps<'_>) -> ElevatedOutcome {
    let is_in_catalogue = is_allowed(command);

    if is_in_catalogue {
        run_command(command, deps)
    } else {
        refused(RefusalReason::CommandNotInCatalogue)
    } // End of if is_in_catalogue.
} // End of fn run_mechanism.

/// Runs `command` and turns its output into an outcome.
fn run_command(command: &candor_os::OsCommand, deps: &HelperDeps<'_>) -> ElevatedOutcome {
    match deps.runner.run(command, deps.cancel) {
        Ok(output) => done(&output),
        Err(error) => failed(&error),
    } // End of match run.
} // End of fn run_command.

/// The `Done` outcome of a finished command, its standard output capped.
fn done(output: &CommandOutput) -> ElevatedOutcome {
    let kept: usize = output.stdout.len().min(MAX_STDOUT_IN_RESPONSE);
    let stdout: Vec<u8> = output.stdout.get(..kept).unwrap_or_default().to_vec();

    ElevatedOutcome::Done {
        exit_code: Some(output.exit_code),
        stdout,
    }
} // End of fn done.

/// Validates the handler set, then saves, sets, runs and restores.
fn run_disk_cleanup(handlers: &[String], profile: u16, deps: &HelperDeps<'_>) -> ElevatedOutcome {
    match check_handlers(handlers, profile, deps.exclusions) {
        Ok(()) => select_and_run(handlers, deps),
        Err(reason) => refused(reason),
    } // End of match check_handlers.
} // End of fn run_disk_cleanup.

/// Refuses an unknown profile, an empty, duplicated or unknown handler, or an excluded rule.
fn check_handlers(
    handlers: &[String],
    profile: u16,
    exclusions: &ExclusionList,
) -> Result<(), RefusalReason> {
    let unique: BTreeSet<&str> = handlers.iter().map(String::as_str).collect();
    let is_known_shape =
        profile == DISK_CLEANUP_PROFILE && !handlers.is_empty() && unique.len() == handlers.len();
    let rules: Option<Vec<&str>> = handlers
        .iter()
        .map(|handler| disk_cleanup_rule(handler))
        .collect();

    'done: {
        let Some(rules) = rules.filter(|_| is_known_shape) else {
            break 'done Err(RefusalReason::CommandNotInCatalogue);
        }; // End of let-else rules.
        let is_excluded = rules.iter().any(|rule| is_rule_excluded(exclusions, rule));

        if is_excluded {
            break 'done Err(RefusalReason::Excluded);
        } // End of if is_excluded.

        Ok(())
    } // End of block 'done.
} // End of fn check_handlers.

/// True when the exclusion list names `rule_id` (a rule exclusion; no path is involved).
fn is_rule_excluded(exclusions: &ExclusionList, rule_id: &str) -> bool {
    exclusions
        .file()
        .rules
        .iter()
        .any(|rule| rule.id == rule_id)
} // End of fn is_rule_excluded.

/// Saves every handler's profile value, selects only `handlers`, runs Disk Cleanup, then
/// restores every saved value (also when the run failed).
fn select_and_run(handlers: &[String], deps: &HelperDeps<'_>) -> ElevatedOutcome {
    let value_name: String = super::catalogue::state_flags_value_name();
    let saved: Vec<(String, Option<u32>)> = match save_state_flags(deps.state_flags, &value_name) {
        Ok(saved) => saved,
        Err(error) => return failed(&error),
    }; // End of match save_state_flags.
    let selected: Result<(), OsError> =
        select_handlers(deps.state_flags, &saved, handlers, &value_name);
    let ran: ElevatedOutcome = match selected {
        Ok(()) => run_command(&disk_cleanup_command(), deps),
        Err(error) => failed(&error),
    }; // End of match selected.
    let restored: Result<(), OsError> = restore_state_flags(deps.state_flags, &saved, &value_name);

    match restored {
        Ok(()) => ran,
        Err(error) => failed(&error),
    } // End of match restored.
} // End of fn select_and_run.

/// Reads the profile value of every handler key on the machine.
///
/// # Errors
///
/// The first [`OsError`] of the store.
pub fn save_state_flags(
    store: &dyn StateFlagsStore,
    value_name: &str,
) -> Result<Vec<(String, Option<u32>)>, OsError> {
    let names: Vec<String> = store.handler_names()?;
    let mut saved: Vec<(String, Option<u32>)> = Vec::with_capacity(names.len());

    for name in names {
        let value: Option<u32> = store.read(&name, value_name)?;

        saved.push((name, value));
    } // End of for name.

    Ok(saved)
} // End of fn save_state_flags.

/// Selects exactly `handlers`: their value becomes [`STATE_FLAGS_SELECTED`], every other
/// handler's value is removed. A confirmed handler missing on this machine is an error.
///
/// # Errors
///
/// The first [`OsError`] of the store; `NotFound` when a handler key is missing.
pub fn select_handlers(
    store: &dyn StateFlagsStore,
    saved: &[(String, Option<u32>)],
    handlers: &[String],
    value_name: &str,
) -> Result<(), OsError> {
    let missing: Option<&String> = handlers
        .iter()
        .find(|handler| !saved.iter().any(|(name, _)| name == *handler));

    if let Some(handler) = missing {
        return Err(missing_handler(handler));
    } // End of if let missing.

    for (name, _) in saved {
        let is_selected = handlers.contains(name);

        if is_selected {
            store.write(name, value_name, STATE_FLAGS_SELECTED)?;
        } else {
            store.remove(name, value_name)?;
        } // End of if is_selected.
    } // End of for name.

    Ok(())
} // End of fn select_handlers.

/// Writes every saved value back (removing the ones that were absent); tries every handler and
/// returns the first error.
///
/// # Errors
///
/// The first [`OsError`] of the store.
pub fn restore_state_flags(
    store: &dyn StateFlagsStore,
    saved: &[(String, Option<u32>)],
    value_name: &str,
) -> Result<(), OsError> {
    let mut first_error: Option<OsError> = None;

    for (name, value) in saved {
        let restored: Result<(), OsError> = match value {
            Some(old) => store.write(name, value_name, *old),
            None => store.remove(name, value_name),
        }; // End of match value.

        if let Err(error) = restored {
            first_error.get_or_insert(error);
        } // End of if let error.
    } // End of for name.

    first_error.map_or(Ok(()), Err)
} // End of fn restore_state_flags.

/// The error for a confirmed handler that has no key on this machine.
fn missing_handler(handler: &str) -> OsError {
    OsError::new(
        candor_os::OsOperation::RunCommand,
        candor_os::OsTarget::Volume(handler.to_owned()),
        candor_os::OsErrorKind::NotFound,
    )
} // End of fn missing_handler.

/// Re-checks the target, then applies the SDDL through the writer.
fn restore_security(
    path: &Path,
    file_key: FileKey,
    sddl: &str,
    deps: &HelperDeps<'_>,
) -> ElevatedOutcome {
    let identity: FileIdentityInfo = match deps.identity.identify(path) {
        Ok(identity) => identity,
        Err(error) => return failed(&error),
    }; // End of match identify.

    match check_target(path, &identity, file_key, deps) {
        Ok(()) => apply_security(&identity, file_key, sddl, deps),
        Err(reason) => refused(reason),
    } // End of match check_target.
} // End of fn restore_security.

/// Refuses a protected or excluded target (requested or final path), then a key mismatch.
fn check_target(
    path: &Path,
    identity: &FileIdentityInfo,
    file_key: FileKey,
    deps: &HelperDeps<'_>,
) -> Result<(), RefusalReason> {
    let paths: [&Path; 2] = [path, identity.final_path.as_path()];
    let is_protected = paths
        .iter()
        .any(|candidate| deps.protected.check(candidate).is_err());
    let is_excluded = paths
        .iter()
        .any(|candidate| is_path_excluded(deps.exclusions, candidate, identity.key));
    let is_other_file = identity.key != file_key;

    if is_protected {
        Err(RefusalReason::Protected)
    } else if is_excluded {
        Err(RefusalReason::Excluded)
    } else if is_other_file {
        Err(RefusalReason::FileKeyMismatch)
    } else {
        Ok(())
    } // End of if is_protected.
} // End of fn check_target.

/// True when the exclusion list covers `path` or `key`.
fn is_path_excluded(exclusions: &ExclusionList, path: &Path, key: FileKey) -> bool {
    let query = ExclusionQuery {
        path,
        file_key: Some(key),
        rule_id: RESTORE_RULE_ID,
    };

    exclusions.excludes(&query)
} // End of fn is_path_excluded.

/// Applies the SDDL to the identified final path.
fn apply_security(
    identity: &FileIdentityInfo,
    file_key: FileKey,
    sddl: &str,
    deps: &HelperDeps<'_>,
) -> ElevatedOutcome {
    match deps
        .security
        .apply_sddl(&identity.final_path, file_key, sddl)
    {
        Ok(()) => ElevatedOutcome::Done {
            exit_code: None,
            stdout: Vec::new(),
        },
        Err(error) => failed(&error),
    } // End of match apply_sddl.
} // End of fn apply_security.
