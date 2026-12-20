//! Runs the OS tools of the closed `SystemProgram` set by their absolute path under the real
//! `%SystemRoot%` (`GetSystemWindowsDirectoryW`, never the environment or `PATH`), with the
//! arguments passed one by one (no shell), no window, standard input closed, standard output
//! and error captured up to [`MAX_CAPTURE_BYTES`] each, and the child killed when the cancel
//! token fires. It never elevates: an elevated run goes through the elevated helper.
//!
//! The child starts suspended, joins a kill-on-close Job Object and only then resumes, so
//! every process it starts (for example `DismHost.exe`) is in the job from the start. A
//! cancel ends the whole job; after a normal exit the job is released and leftover processes
//! keep running, as they would without it.

use std::ffi::OsString;
use std::io::{self, Read};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::thread::{self, ScopedJoinHandle};
use std::time::Duration;

use candor_os::{
    CancelToken, CommandOutput, OsCommand, OsCommandRunner, OsError, OsErrorKind, OsOperation,
    OsTarget, SystemProgram,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

use crate::error::from_windows;
use crate::handle::OwnedHandle;
use crate::job_limits::KillOnCloseJob;

/// The most bytes kept of each of standard output and standard error; the rest is read and
/// discarded so the child never blocks on a full pipe.
pub const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// `CREATE_NO_WINDOW`: no console window for the child.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `CREATE_SUSPENDED`: the child's first thread waits until it joined its job.
const CREATE_SUSPENDED: u32 = 0x0000_0004;

/// `ResumeThread`'s failure value.
const RESUME_FAILED: u32 = u32::MAX;

/// How often a running child is polled for exit and cancellation.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// The largest `%SystemRoot%` path accepted, in UTF-16 units.
const MAX_SYSTEM_ROOT_UNITS: usize = 32_768;

/// Runs OS tools from the closed set.
#[derive(Debug, Clone)]
pub struct WindowsCommandRunner {
    system_root: PathBuf,
} // End of struct WindowsCommandRunner.

impl WindowsCommandRunner {
    /// A runner resolving programs under the real `%SystemRoot%`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `RunCommand` when the Windows folder cannot be read.
    pub fn new() -> Result<Self, OsError> {
        let system_root: PathBuf = system_root()?;

        Ok(Self { system_root })
    } // End of fn new.

    /// The `%SystemRoot%` programs are resolved under.
    #[must_use]
    pub fn system_root(&self) -> &Path {
        &self.system_root
    } // End of fn system_root.

    /// The absolute path of `program`.
    #[must_use]
    pub fn program_path(&self, program: SystemProgram) -> PathBuf {
        self.system_root.join(program.relative_path())
    } // End of fn program_path.

    /// The process builder for `command`, without starting it: absolute program path,
    /// arguments one by one, no window, standard input closed, output piped.
    #[must_use]
    pub fn build(&self, command: &OsCommand) -> Command {
        let program: PathBuf = self.program_path(command.program);

        build_process(&program, &command.args)
    } // End of fn build.
} // End of impl WindowsCommandRunner.

impl OsCommandRunner for WindowsCommandRunner {
    fn run(&self, command: &OsCommand, cancel: &CancelToken) -> Result<CommandOutput, OsError> {
        let program: PathBuf = self.program_path(command.program);

        run_program(&program, &command.args, cancel)
    } // End of fn run.
} // End of impl OsCommandRunner for WindowsCommandRunner.

/// Reads the Windows folder (`%SystemRoot%`) from the OS.
fn system_root() -> Result<PathBuf, OsError> {
    // SAFETY: a `None` buffer only asks for the needed length.
    let needed: u32 = unsafe { GetSystemWindowsDirectoryW(None) };
    let length: usize = usize::try_from(needed).unwrap_or(0);
    let is_unusable = length == 0 || length > MAX_SYSTEM_ROOT_UNITS;

    if is_unusable {
        return Err(run_error(OsErrorKind::InvalidData));
    } // End of if is_unusable.

    let mut buffer: Vec<u16> = vec![0; length];

    // SAFETY: `buffer` holds `length` units, the size the first call asked for.
    let written: u32 = unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) };
    let filled: usize = usize::try_from(written).unwrap_or(usize::MAX);
    let units: Option<&[u16]> = buffer.get(..filled).filter(|units| !units.is_empty());

    match units {
        Some(units) => Ok(PathBuf::from(OsString::from_wide(units))),
        None => Err(run_error(OsErrorKind::InvalidData)),
    } // End of match units.
} // End of fn system_root.

/// The process builder for `program` with `args`.
fn build_process(program: &Path, args: &[OsString]) -> Command {
    let mut process = Command::new(program);

    process
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    process
} // End of fn build_process.

/// Starts `program`, captures its output and waits for it; kills it when `cancel` fires.
/// Refuses to start when `cancel` already fired.
pub(crate) fn run_program(
    program: &Path,
    args: &[OsString],
    cancel: &CancelToken,
) -> Result<CommandOutput, OsError> {
    let is_cancelled = cancel.is_cancelled();

    if is_cancelled {
        return Err(cancelled(program));
    } // End of if is_cancelled.

    let mut running: RunningChild = start_in_job(program, args)?;
    let stdout: Option<ChildStdout> = running.child.stdout.take();
    let stderr: Option<ChildStderr> = running.child.stderr.take();

    thread::scope(|scope| {
        let stdout_reader: ScopedJoinHandle<'_, io::Result<Vec<u8>>> =
            scope.spawn(move || capture(stdout));
        let stderr_reader: ScopedJoinHandle<'_, io::Result<Vec<u8>>> =
            scope.spawn(move || capture(stderr));
        let waited: Result<ExitStatus, OsError> = wait_or_kill(&mut running, program, cancel);
        let stdout_bytes: Vec<u8> = joined(stdout_reader, program)?;
        let stderr_bytes: Vec<u8> = joined(stderr_reader, program)?;
        let status: ExitStatus = waited?;

        Ok(CommandOutput {
            exit_code: status.code().unwrap_or(i32::MIN),
            stdout: stdout_bytes,
            stderr: stderr_bytes,
        })
    }) // End of scope readers.
} // End of fn run_program.

/// A started child and the job holding it and everything it starts.
struct RunningChild {
    /// The child process.
    child: Child,
    /// Its kill-on-close job; `None` once released or ended.
    job: Option<KillOnCloseJob>,
} // End of struct RunningChild.

/// Starts `program` suspended, puts it in a new kill-on-close job, then resumes it. A child
/// that cannot be contained is killed before the error returns.
fn start_in_job(program: &Path, args: &[OsString]) -> Result<RunningChild, OsError> {
    let mut process: Command = build_process(program, args);
    let mut child: Child = process
        .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
        .spawn()
        .map_err(|error| io_failure(program, error))?;

    match contain(&child) {
        Ok(job) => Ok(RunningChild {
            child,
            job: Some(job),
        }),
        Err(error) => {
            kill(&mut child, program)?;
            Err(error)
        }
    } // End of match contain.
} // End of fn start_in_job.

/// Puts the suspended `child` in a new kill-on-close job and resumes it.
fn contain(child: &Child) -> Result<KillOnCloseJob, OsError> {
    let job = KillOnCloseJob::create()?;

    job.assign(child)?;
    resume_first_thread(child.id())?;
    Ok(job)
} // End of fn contain.

/// Resumes the one thread of the just-created, suspended process `pid`.
fn resume_first_thread(pid: u32) -> Result<(), OsError> {
    let thread_id: u32 = first_thread_of(pid)?;
    // SAFETY: OpenThread has no pointer arguments; the thread id comes from a snapshot.
    let opened = unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, thread_id) };
    let raw = opened.map_err(|error| windows_run_error(&error))?;
    // SAFETY: OpenThread just returned this handle to us; nothing else owns it.
    let thread: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };
    let thread: OwnedHandle = thread.ok_or_else(|| run_error(OsErrorKind::InvalidData))?;
    // SAFETY: the handle is open with THREAD_SUSPEND_RESUME.
    let previous: u32 = unsafe { ResumeThread(thread.raw()) };
    let has_failed = previous == RESUME_FAILED;

    if has_failed {
        return Err(run_error(OsErrorKind::Other));
    } // End of if has_failed.

    Ok(())
} // End of fn resume_first_thread.

/// The id of the first thread of `pid` in a thread snapshot (a suspended new process has one).
fn first_thread_of(pid: u32) -> Result<u32, OsError> {
    // SAFETY: TH32CS_SNAPTHREAD with process id 0 snapshots every thread; no pointers.
    let created = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    let raw = created.map_err(|error| windows_run_error(&error))?;
    // SAFETY: CreateToolhelp32Snapshot just returned this handle to us; nothing else owns it.
    let snapshot: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };
    let snapshot: OwnedHandle = snapshot.ok_or_else(|| run_error(OsErrorKind::InvalidData))?;
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>()).unwrap_or(u32::MAX),
        ..THREADENTRY32::default()
    };
    // SAFETY: the snapshot is open; `entry` is a live THREADENTRY32 with `dwSize` set.
    let mut has_entry: bool = unsafe { Thread32First(snapshot.raw(), &raw mut entry) }.is_ok();

    while has_entry {
        let is_owned = entry.th32OwnerProcessID == pid;

        if is_owned {
            return Ok(entry.th32ThreadID);
        } // End of if is_owned.

        // SAFETY: as above; each call advances the snapshot, which ends with an error.
        has_entry = unsafe { Thread32Next(snapshot.raw(), &raw mut entry) }.is_ok();
    } // End of while has_entry.

    Err(run_error(OsErrorKind::ProcessGone))
} // End of fn first_thread_of.

/// Polls the child until it exits, then releases its job; when `cancel` fires, ends the
/// whole job (the child and everything it started) and reaps the child.
fn wait_or_kill(
    running: &mut RunningChild,
    program: &Path,
    cancel: &CancelToken,
) -> Result<ExitStatus, OsError> {
    loop {
        let exited: Option<ExitStatus> = running
            .child
            .try_wait()
            .map_err(|error| io_failure(program, error))?;

        if let Some(status) = exited {
            release_job(running);
            break Ok(status);
        } // End of if let status.

        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            kill_tree(running, program)?;
            break Err(cancelled(program));
        } // End of if is_cancelled.

        thread::sleep(POLL_INTERVAL);
    } // End of loop exited.
} // End of fn wait_or_kill.

/// Releases the job of a child that exited normally.
fn release_job(running: &mut RunningChild) {
    if let Some(job) = running.job.take() {
        // A failed release still closes the job, which only ends processes the tool left
        // behind; the tool's own result stands, so the error is deliberately dropped.
        drop(job.release());
    } // End of if let job.
} // End of fn release_job.

/// Ends every process in the child's job, then kills and reaps the child itself.
fn kill_tree(running: &mut RunningChild, program: &Path) -> Result<(), OsError> {
    if let Some(job) = running.job.take() {
        // Closing the job (the drop below) ends its processes as well, so a refused
        // terminate is covered; the child itself is killed next in any case.
        drop(job.terminate_all());
        drop(job);
    } // End of if let job.

    kill(&mut running.child, program)
} // End of fn kill_tree.

/// Kills `child` and waits for it, so no process is left running.
fn kill(child: &mut Child, program: &Path) -> Result<(), OsError> {
    let killed: io::Result<()> = child.kill();

    // A child that exited between the poll and the kill fails with InvalidInput; reaping it
    // below is what matters.
    drop(killed);
    child
        .wait()
        .map(drop)
        .map_err(|error| io_failure(program, error))
} // End of fn kill.

/// Reads a stream to its end, keeping at most [`MAX_CAPTURE_BYTES`].
fn capture<R: Read>(stream: Option<R>) -> io::Result<Vec<u8>> {
    let Some(mut stream) = stream else {
        return Ok(Vec::new());
    }; // End of let-else stream.
    let mut kept: Vec<u8> = Vec::new();
    let limit: u64 = u64::try_from(MAX_CAPTURE_BYTES).unwrap_or(u64::MAX);

    stream.by_ref().take(limit).read_to_end(&mut kept)?;
    io::copy(&mut stream, &mut io::sink())?;
    Ok(kept)
} // End of fn capture.

/// The captured bytes of a reader thread.
fn joined(
    reader: ScopedJoinHandle<'_, io::Result<Vec<u8>>>,
    program: &Path,
) -> Result<Vec<u8>, OsError> {
    match reader.join() {
        Ok(captured) => captured.map_err(|error| io_failure(program, error)),
        Err(_) => Err(run_error(OsErrorKind::Other)),
    } // End of match join.
} // End of fn joined.

/// A `RunCommand` error from an I/O failure.
fn io_failure(program: &Path, error: io::Error) -> OsError {
    let kind: OsErrorKind = match error.kind() {
        io::ErrorKind::NotFound => OsErrorKind::NotFound,
        io::ErrorKind::PermissionDenied => OsErrorKind::AccessDenied,
        _ => OsErrorKind::Other,
    }; // End of match kind.

    OsError::new(
        OsOperation::RunCommand,
        OsTarget::Path(program.to_path_buf()),
        kind,
    )
    .with_source(error)
} // End of fn io_failure.

/// The error of a cancelled run.
fn cancelled(program: &Path) -> OsError {
    OsError::cancelled(
        OsOperation::RunCommand,
        OsTarget::Path(program.to_path_buf()),
    )
} // End of fn cancelled.

/// A `RunCommand` error from a Windows API error.
fn windows_run_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::RunCommand, OsTarget::System, error)
} // End of fn windows_run_error.

/// A `RunCommand` error of `kind`.
fn run_error(kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::RunCommand, OsTarget::System, kind)
} // End of fn run_error.

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// The environment variable that turns [`sleeper_child`] into a long sleep.
    const SLEEPER_VAR: &str = "CANDOR_COMMAND_RUNNER_SLEEPER";

    /// The argument prefix that makes [`sleeper_child`] start a sleeping grandchild first and
    /// write its process id to the path after the prefix.
    const GRANDCHILD_MARK: &str = "CANDOR_COMMAND_RUNNER_GRANDCHILD=";

    /// The test-binary arguments that run only [`sleeper_child`] as a sleeper.
    fn sleeper_args() -> Vec<OsString> {
        [
            "--exact",
            "command_runner::tests::sleeper_child",
            "--ignored",
            "--nocapture",
            "--skip",
            SLEEPER_VAR,
        ]
        .iter()
        .map(OsString::from)
        .collect()
    } // End of fn sleeper_args.

    /// Starts a sleeping grandchild and writes its id to `pid_file` (through a rename, so a
    /// reader never sees a partial file).
    fn start_grandchild(pid_file: &Path) -> Child {
        let exe: PathBuf = std::env::current_exe().unwrap();
        let grandchild: Child = Command::new(exe).args(sleeper_args()).spawn().unwrap();
        let partial: PathBuf = pid_file.with_extension("partial");

        std::fs::write(&partial, grandchild.id().to_string()).unwrap();
        std::fs::rename(&partial, pid_file).unwrap();
        grandchild
    } // End of fn start_grandchild.

    /// True when process `pid` is gone, or ends within `timeout`.
    fn has_exited_within(pid: u32, timeout: Duration) -> bool {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };

        // SAFETY: OpenProcess takes no pointers.
        let Ok(raw) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else {
            return true;
        }; // End of let-else raw.
        // SAFETY: OpenProcess just returned this handle to us; nothing else owns it.
        let process: OwnedHandle = unsafe { OwnedHandle::new(raw) }.unwrap();
        let millis: u32 = u32::try_from(timeout.as_millis()).unwrap();
        // SAFETY: the handle is open with SYNCHRONIZE.
        let waited = unsafe { WaitForSingleObject(process.raw(), millis) };

        waited == WAIT_OBJECT_0
    } // End of fn has_exited_within.

    /// Not a test: the child process the cancel test starts (this test binary re-executed).
    /// Sleeps only when started by that test (its argument list names it exactly).
    #[test]
    #[ignore = "child process of command_runner_kills_the_child_on_cancel"]
    fn sleeper_child() {
        let is_child = std::env::args().any(|arg| arg == SLEEPER_VAR);
        let pid_file: Option<PathBuf> =
            std::env::args().find_map(|arg| arg.strip_prefix(GRANDCHILD_MARK).map(PathBuf::from));

        let grandchild: Option<Child> = pid_file.map(|path| start_grandchild(&path));

        if is_child {
            thread::sleep(Duration::from_secs(60));
        }

        if let Some(mut started) = grandchild {
            drop(started.kill());
            started.wait().unwrap();
        }
    } // End of fn sleeper_child.

    #[test]
    fn command_runner_kills_the_child_on_cancel() {
        let exe: PathBuf = std::env::current_exe().unwrap();
        let args: Vec<OsString> = sleeper_args();
        let cancel = CancelToken::new();
        let trigger = cancel.clone();
        let started = Instant::now();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            trigger.cancel();
        });
        let result = run_program(&exe, &args, &cancel);

        canceller.join().unwrap();
        assert!(result.unwrap_err().is_cancelled());
        assert!(started.elapsed() < Duration::from_secs(30));
    } // End of fn command_runner_kills_the_child_on_cancel.

    #[test]
    fn command_runner_cancel_also_ends_the_childs_own_children() {
        let sandbox = match candor_testkit::Sandbox::new("runner-grandchild") {
            Ok(created) => created,
            Err(candor_testkit::SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                return;
            }
            Err(other) => panic!("cannot create the sandbox: {other}"),
        };
        let pid_file: PathBuf = sandbox.check(Path::new("grandchild.pid")).unwrap();
        let exe: PathBuf = std::env::current_exe().unwrap();
        let mut mark = OsString::from(GRANDCHILD_MARK);
        mark.push(pid_file.as_os_str());
        let mut args: Vec<OsString> = sleeper_args();
        args.extend([OsString::from("--skip"), mark]);
        let cancel = CancelToken::new();
        let trigger = cancel.clone();
        let watched: PathBuf = pid_file.clone();
        let canceller = thread::spawn(move || {
            let started = Instant::now();

            while !watched.exists() && started.elapsed() < Duration::from_secs(30) {
                thread::sleep(Duration::from_millis(50));
            }
            trigger.cancel();
        });

        let result = run_program(&exe, &args, &cancel);
        canceller.join().unwrap();
        let grandchild: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        assert!(result.unwrap_err().is_cancelled());
        assert!(has_exited_within(grandchild, Duration::from_secs(10)));
    } // End of fn command_runner_cancel_also_ends_the_childs_own_children.

    #[test]
    fn command_runner_releases_the_job_after_a_normal_exit() {
        let exe: PathBuf = std::env::current_exe().unwrap();
        let args: Vec<OsString> = ["--exact", "command_runner::tests::no_such_test"]
            .iter()
            .map(OsString::from)
            .collect();

        let output: CommandOutput = run_program(&exe, &args, &CancelToken::new()).unwrap();

        assert_eq!(output.exit_code, 0);
    } // End of fn command_runner_releases_the_job_after_a_normal_exit.

    #[test]
    fn command_runner_does_not_start_when_already_cancelled() {
        let runner = WindowsCommandRunner::new().unwrap();
        let cancel = CancelToken::new();
        let command = OsCommand {
            program: SystemProgram::Dism,
            args: Vec::new(),
        };

        cancel.cancel();
        assert!(runner.run(&command, &cancel).unwrap_err().is_cancelled());
    } // End of fn command_runner_does_not_start_when_already_cancelled.

    #[test]
    fn command_runner_captures_and_caps_output() {
        let bytes: Vec<u8> = vec![b'x'; MAX_CAPTURE_BYTES + 10];
        let kept: Vec<u8> = capture(Some(bytes.as_slice())).unwrap();

        assert_eq!(kept.len(), MAX_CAPTURE_BYTES);
        assert!(capture::<&[u8]>(None).unwrap().is_empty());
    } // End of fn command_runner_captures_and_caps_output.
} // End of mod tests.
