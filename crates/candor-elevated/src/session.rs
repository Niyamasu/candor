//! The Windows composition of the helper: connect, read one request, answer it, exit.
//!
//! A request that does not decode is refused without loading any policy. A valid request gets
//! the policy loaded fresh by the helper itself (the exclusion list from
//! `%LOCALAPPDATA%\Candor\exclusions.toml`, the protected-path policy from the known folders),
//! never taken from the unelevated side.
//!
//! Before anything else the helper limits DLL loading to System32, so a DLL planted next to it
//! is never loaded into the elevated process. The `HKLM` Disk Cleanup key is opened only when a
//! Disk Cleanup request first touches it. While a request runs, a watcher fires its cancel
//! token as soon as Candor's end of the pipe closes (Candor cancelled, timed out or exited),
//! so an elevated command does not outlive the run that asked for it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use candor_core::cleaning::{ExclusionList, PlanError, ProtectedPaths};
use candor_core::elevation::handler::{
    CareStores, HelperDeps, PeerCheck, SecurityWriter, StateFlagsStore, handle_request_with_care,
    refusal, refusal_reason, response,
};
use candor_core::elevation::{
    ElevatedOutcome, ElevatedResponse, MAX_REQUEST_BYTES, RefusalReason, decode_request,
    encode_response,
};
use candor_os::{
    CancelToken, FileIdentity, FileKey, KnownFolder, KnownFolders, OsCommandRunner, OsError,
    OsErrorKind, ServiceStore, StartupStore, TaskStore, ToMessage,
};
use candor_os_windows::command_runner::WindowsCommandRunner;
use candor_os_windows::elevation::{
    VolumeCachesKey, restore_security_by_handle, restrict_dll_search_to_system32,
};
use candor_os_windows::identity::WindowsFileIdentity;
use candor_os_windows::known_folders::WindowsKnownFolders;
use candor_os_windows::pipe::{PipeClient, PipeError};
use candor_os_windows::services_config::WindowsServiceStore;
use candor_os_windows::startup::WindowsStartupStore;
use candor_os_windows::tasks::WindowsTaskStore;

use crate::{HelperExit, parse_args, render};

/// The exclusion file, relative to `%LOCALAPPDATA%`.
const EXCLUSIONS_FILE: [&str; 2] = ["Candor", "exclusions.toml"];

/// How often the watcher checks whether Candor's end of the pipe is still open.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// The `StateFlagsStore` over a [`VolumeCachesKey`], opened when first used.
#[derive(Debug)]
pub struct WindowsStateFlags {
    /// The key, once opened (set at once by `new`).
    key: OnceLock<VolumeCachesKey>,
} // End of struct WindowsStateFlags.

impl WindowsStateFlags {
    /// Wraps an open `key` (a test key in tests).
    #[must_use]
    pub fn new(key: VolumeCachesKey) -> Self {
        Self {
            key: OnceLock::from(key),
        }
    } // End of fn new.

    /// The machine key, opened only when a Disk Cleanup request first reads or writes it, so
    /// no other request type ever opens `HKLM`.
    #[must_use]
    pub fn machine_on_demand() -> Self {
        Self {
            key: OnceLock::new(),
        }
    } // End of fn machine_on_demand.

    /// The key, opening the machine key on first use.
    fn key(&self) -> Result<&VolumeCachesKey, OsError> {
        if let Some(open) = self.key.get() {
            return Ok(open);
        } // End of if let open.

        let opened: VolumeCachesKey = VolumeCachesKey::machine()?;

        Ok(self.key.get_or_init(|| opened))
    } // End of fn key.
} // End of impl WindowsStateFlags.

impl StateFlagsStore for WindowsStateFlags {
    fn handler_names(&self) -> Result<Vec<String>, OsError> {
        self.key()?.handler_names()
    } // End of fn handler_names.

    fn read(&self, handler: &str, value_name: &str) -> Result<Option<u32>, OsError> {
        self.key()?.read_dword(handler, value_name)
    } // End of fn read.

    fn write(&self, handler: &str, value_name: &str, value: u32) -> Result<(), OsError> {
        self.key()?.write_dword(handler, value_name, value)
    } // End of fn write.

    fn remove(&self, handler: &str, value_name: &str) -> Result<(), OsError> {
        self.key()?.delete_value(handler, value_name)
    } // End of fn remove.
} // End of impl StateFlagsStore for WindowsStateFlags.

/// The `SecurityWriter` that restores owner and DACL through one verified handle.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsSecurityWriter;

impl SecurityWriter for WindowsSecurityWriter {
    fn apply_sddl(&self, path: &Path, expected_key: FileKey, sddl: &str) -> Result<(), OsError> {
        restore_security_by_handle(path, expected_key, sddl)
    } // End of fn apply_sddl.
} // End of impl SecurityWriter for WindowsSecurityWriter.

/// Everything the handler needs, owned.
pub struct HelperParts {
    /// Identifies targets by handle.
    pub identity: Box<dyn FileIdentity>,
    /// The exclusion list.
    pub exclusions: ExclusionList,
    /// The protected-path policy.
    pub protected: ProtectedPaths,
    /// Runs catalogue commands.
    pub runner: Box<dyn OsCommandRunner>,
    /// The Disk Cleanup selection values.
    pub state_flags: Box<dyn StateFlagsStore>,
    /// Writes privileged security.
    pub security: Box<dyn SecurityWriter>,
    /// Service start configurations (`SetServiceStart`).
    pub services: Box<dyn ServiceStore>,
    /// Scheduled-task states (`SetTaskState`).
    pub tasks: Box<dyn TaskStore>,
    /// Boot events (`ReadBootEvents`).
    pub startup: Box<dyn StartupStore>,
} // End of struct HelperParts.

impl HelperParts {
    /// The handler's view, with a verified peer.
    #[must_use]
    pub fn deps<'a>(&'a self, cancel: &'a CancelToken) -> HelperDeps<'a> {
        HelperDeps {
            identity: self.identity.as_ref(),
            exclusions: &self.exclusions,
            protected: &self.protected,
            runner: self.runner.as_ref(),
            state_flags: self.state_flags.as_ref(),
            security: self.security.as_ref(),
            peer: PeerCheck::Verified,
            cancel,
        }
    } // End of fn deps.

    /// The care stores of the service, task and boot-event operations.
    #[must_use]
    pub fn care(&self) -> CareStores<'_> {
        CareStores {
            services: self.services.as_ref(),
            tasks: self.tasks.as_ref(),
            startup: self.startup.as_ref(),
        }
    } // End of fn care.
} // End of impl HelperParts.

/// Why the helper's policy could not be loaded (it then answers `Failed` and acts on nothing).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// An OS call failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// The exclusion list or the protected-path policy is unusable.
    #[error(transparent)]
    Plan(#[from] PlanError),
} // End of enum LoadError.

impl LoadError {
    /// The OS code, when there is one.
    #[must_use]
    pub fn os_code(&self) -> Option<i32> {
        match self {
            Self::Os(error) => error.code(),
            Self::Plan(_) => None,
        } // End of match self.
    } // End of fn os_code.
} // End of impl LoadError.

/// Runs the helper with the arguments after the program name.
#[must_use]
pub fn run(args: &[OsString]) -> HelperExit {
    if let Err(error) = restrict_dll_search_to_system32() {
        print_message(&error.to_message());
        return HelperExit::Failed;
    } // End of if let error.

    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            print_message(&error.to_message());
            return HelperExit::Usage;
        }
    }; // End of match parse_args.

    match PipeClient::connect(&parsed.pipe_name) {
        Ok(client) => serve(&client, machine_parts),
        Err(PipeError::WrongPeer { .. }) => HelperExit::WrongServer,
        Err(PipeError::BadName) => {
            print_message(&crate::ArgsError::Usage.to_message());
            HelperExit::Usage
        }
        Err(error) => {
            print_message(&error.to_message());
            HelperExit::Failed
        }
    } // End of match connect.
} // End of fn run.

/// Reads one request from `client`, answers it and returns the exit. `load_parts` runs only
/// for a request that decodes.
pub fn serve<F>(client: &PipeClient, load_parts: F) -> HelperExit
where
    F: FnOnce() -> Result<HelperParts, LoadError>,
{
    let bytes: Vec<u8> = match client.receive(MAX_REQUEST_BYTES) {
        Ok(bytes) => bytes,
        Err(PipeError::Oversized { .. }) => {
            return send(client, &refusal(RefusalReason::Oversized));
        }
        Err(error) => {
            print_message(&error.to_message());
            return HelperExit::Failed;
        }
    }; // End of match receive.

    // Recovery operations keep the pipe open (block reads, MFT metadata) and are served by
    // their own loop; everything else is one request, one response.
    if let Some(request) = crate::streams::recovery_request(&bytes) {
        return crate::streams::serve(client, &request);
    } // End of if let request.

    let answer: ElevatedResponse = answer(client, &bytes, load_parts);

    send(client, &answer)
} // End of fn serve.

/// The response to `bytes`.
fn answer<F>(client: &PipeClient, bytes: &[u8], load_parts: F) -> ElevatedResponse
where
    F: FnOnce() -> Result<HelperParts, LoadError>,
{
    if let Err(error) = decode_request(bytes) {
        return refusal(refusal_reason(&error));
    } // End of if let error.

    match load_parts() {
        Ok(parts) => handle_watched(client, bytes, &parts),
        Err(error) => response(ElevatedOutcome::Failed {
            os_code: error.os_code(),
        }),
    } // End of match load_parts.
} // End of fn answer.

/// Handles the request while a watcher thread cancels it once Candor's end of the pipe closes.
fn handle_watched(client: &PipeClient, bytes: &[u8], parts: &HelperParts) -> ElevatedResponse {
    let cancel = CancelToken::new();
    let finished = AtomicBool::new(false);

    std::thread::scope(|scope| {
        scope.spawn(|| watch_server(client, &cancel, &finished));

        let care: CareStores<'_> = parts.care();
        let answer: ElevatedResponse =
            handle_request_with_care(bytes, &parts.deps(&cancel), Some(&care));

        // Release pairs with the watcher's Acquire load; the flag only ends its loop.
        finished.store(true, Ordering::Release);
        answer
    }) // End of scope watcher.
} // End of fn handle_watched.

/// Fires `cancel` when the server is gone; ends once the request has finished.
fn watch_server(client: &PipeClient, cancel: &CancelToken, finished: &AtomicBool) {
    while is_running(finished) {
        let is_gone = client.is_server_gone();

        if is_gone {
            cancel.cancel();
            return;
        } // End of if is_gone.

        std::thread::sleep(WATCH_INTERVAL);
    } // End of while is_running.
} // End of fn watch_server.

/// True while the request is still being handled.
fn is_running(finished: &AtomicBool) -> bool {
    !finished.load(Ordering::Acquire)
} // End of fn is_running.

/// Encodes and sends `answer`.
fn send(client: &PipeClient, answer: &ElevatedResponse) -> HelperExit {
    let encoded: Vec<u8> = match encode_response(answer) {
        Ok(encoded) => encoded,
        Err(error) => {
            print_message(&error.to_message());
            return HelperExit::Failed;
        }
    }; // End of match encode_response.

    match client.send(&encoded) {
        Ok(()) => HelperExit::Answered,
        Err(error) => {
            print_message(&error.to_message());
            HelperExit::Failed
        }
    } // End of match send.
} // End of fn send.

/// The real policy and OS implementations, loaded fresh by the helper (the service, task and
/// startup stores of the care operations included).
///
/// # Errors
///
/// [`LoadError`] when a known folder, the exclusion file or the runner cannot be loaded (the
/// Disk Cleanup key is opened later, only by a Disk Cleanup request).
pub fn machine_parts() -> Result<HelperParts, LoadError> {
    let known = WindowsKnownFolders::new();
    let protected: ProtectedPaths = ProtectedPaths::from_known_folders(&known)?;
    let exclusions: ExclusionList = load_exclusions(&known)?;
    let runner: WindowsCommandRunner = WindowsCommandRunner::new()?;
    let state_flags = WindowsStateFlags::machine_on_demand();

    Ok(HelperParts {
        identity: Box::new(WindowsFileIdentity::new()),
        exclusions,
        protected,
        runner: Box::new(runner),
        state_flags: Box::new(state_flags),
        security: Box::new(WindowsSecurityWriter),
        services: Box::new(WindowsServiceStore::new()),
        tasks: Box::new(WindowsTaskStore::new()),
        startup: Box::new(WindowsStartupStore::new()),
    })
} // End of fn machine_parts.

/// Reads the user's exclusion list; a missing file is an empty list, an unreadable or invalid
/// one is an error (fail closed).
///
/// # Errors
///
/// [`LoadError`] for an unresolvable folder, an unreadable file or invalid content.
pub fn load_exclusions(known: &dyn KnownFolders) -> Result<ExclusionList, LoadError> {
    let local: PathBuf = known.path(KnownFolder::LocalAppData)?;
    let path: PathBuf = EXCLUSIONS_FILE
        .iter()
        .fold(local, |folder, part| folder.join(part));

    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(ExclusionList::from_toml(&text)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ExclusionList::default()),
        Err(error) => Err(LoadError::Os(
            OsError::new(
                candor_os::OsOperation::ReadDirectory,
                candor_os::OsTarget::Path(path),
                OsErrorKind::Other,
            )
            .with_source(error),
        )),
    } // End of match read_to_string.
} // End of fn load_exclusions.

/// Prints `message` on standard error, rendered from Fluent.
fn print_message(message: &candor_os::Message) {
    match render(message) {
        Ok(text) => eprintln!("{text}"),
        Err(diagnostic) => eprintln!("{diagnostic}"),
    } // End of match render.
} // End of fn print_message.
