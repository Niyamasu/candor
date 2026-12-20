//! The private named pipe between Candor (server, unelevated) and the one-shot elevated helper
//! (client).
//!
//! PLAN.md "Elevation" step 3: the unelevated side creates a random-named pipe with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, one instance and an explicit
//! DACL granting read and write only to the current user's SID (never a NULL descriptor, which
//! would grant read to Everyone and anonymous). The server accepts only the process it started
//! (`GetNamedPipeClientProcessId`); the client accepts only its parent as the server
//! (`GetNamedPipeServerProcessId`) and connects at identification level, so the unelevated
//! server can never impersonate the elevated client.
//!
//! Messages are frames: a 4-byte little-endian length, then that many bytes. A frame longer
//! than the reader's limit is refused from its header, before its body is read.

use std::ffi::OsStr;
use std::fmt::Write as _;

use candor_os::{CancelToken, Message, OsError, OsErrorKind, OsOperation, OsTarget, ToMessage};
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, WAIT_EVENT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT, PeekNamedPipe,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForMultipleObjects};
use windows::core::{PCWSTR, PWSTR};

use crate::error::{from_win32, from_windows};
use crate::handle::OwnedHandle;
use crate::token::{LocalMemory, current_user_sid_string};
use crate::wide::to_wide_nul;

/// Every Candor pipe name starts with this.
pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\candor-";

/// The longest suffix accepted after [`PIPE_NAME_PREFIX`].
const MAX_NAME_SUFFIX: usize = 64;

/// The random bytes in a generated name (128 bits).
const RANDOM_NAME_BYTES: usize = 16;

/// The pipe's in and out buffer sizes (a hint to the OS).
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// How long one wait lasts before cancellation is checked again, in milliseconds.
const WAIT_SLICE_MS: u32 = 100;

/// The frame header: the body length as a little-endian `u32`.
const FRAME_HEADER_BYTES: usize = 4;

/// The SDDL of the pipe: protected DACL, one ACE granting generic read and write to the SID.
const DACL_TEMPLATE_START: &str = "D:P(A;;GRGW;;;";

/// The size limits of the two directions of the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    /// The largest request (server to client).
    pub request_bytes: usize,
    /// The largest response (client to server).
    pub response_bytes: usize,
} // End of struct FrameLimits.

/// A pipe failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PipeError {
    /// The other end is not the expected process.
    #[error("the pipe peer is process {found}, not the expected process {expected}")]
    WrongPeer {
        /// The expected process id.
        expected: u32,
        /// The peer's process id.
        found: u32,
    },
    /// A frame is longer than the reader's limit; its body was not read.
    #[error("a message of {size} bytes exceeds the limit of {limit}")]
    Oversized {
        /// The size the header announced (or the size of a frame being sent).
        size: u64,
        /// The limit.
        limit: usize,
    },
    /// The name is not a Candor pipe name.
    #[error("the pipe name is not a Candor pipe name")]
    BadName,
    /// The OS call failed.
    #[error(transparent)]
    Os(#[from] OsError),
} // End of enum PipeError.

impl PipeError {
    /// The [`OsError`] form, for the `Elevation` trait.
    #[must_use]
    pub fn into_os_error(self) -> OsError {
        match self {
            Self::WrongPeer { found, .. } => OsError::new(
                OsOperation::PipeIo,
                OsTarget::Process(found),
                OsErrorKind::AccessDenied,
            ),
            Self::Oversized { .. } | Self::BadName => pipe_error(OsErrorKind::InvalidData),
            Self::Os(error) => error,
        } // End of match self.
    } // End of fn into_os_error.
} // End of impl PipeError.

impl ToMessage for PipeError {
    fn to_message(&self) -> Message {
        match self {
            Self::WrongPeer { expected, found } => Message::new("elevated-pipe-wrong-peer")
                .with_arg("expected", *expected)
                .with_arg("found", *found),
            Self::Oversized { size, limit } => Message::new("elevated-pipe-oversized")
                .with_arg("size", *size)
                .with_arg("limit", u64::try_from(*limit).unwrap_or(u64::MAX)),
            Self::BadName => Message::new("elevated-pipe-bad-name"),
            Self::Os(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for PipeError.

/// The listening end, before a client connected.
#[derive(Debug)]
pub struct PipeServer {
    pipe: OwnedHandle,
    event: OwnedHandle,
    name: String,
} // End of struct PipeServer.

impl PipeServer {
    /// Creates the pipe under a new random name (`\\.\pipe\candor-` plus 32 hex digits).
    ///
    /// # Errors
    ///
    /// [`PipeError::Os`] when the random name, the DACL or the pipe cannot be created.
    pub fn create() -> Result<Self, PipeError> {
        let name: String = random_pipe_name()?;

        Self::create_named(&name)
    } // End of fn create.

    /// Creates the pipe under `name`, failing when any instance of that name already exists
    /// (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
    ///
    /// # Errors
    ///
    /// [`PipeError::BadName`] for a name outside the Candor prefix, [`PipeError::Os`] when the
    /// name is taken (access denied) or the pipe cannot be created.
    pub fn create_named(name: &str) -> Result<Self, PipeError> {
        check_name(name)?;

        let sid: String = current_user_sid_string()?;
        let descriptor: LocalMemory = descriptor_for_user(&sid)?;
        let pipe: OwnedHandle = create_pipe(name, &descriptor)?;
        let event: OwnedHandle = new_event()?;

        Ok(Self {
            pipe,
            event,
            name: name.to_owned(),
        })
    } // End of fn create_named.

    /// The pipe's full name, passed to the helper.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    } // End of fn name.

    /// The pipe's DACL as SDDL, read back from the kernel object.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `PipeIo` when the security cannot be read.
    pub fn dacl_sddl(&self) -> Result<String, OsError> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();

        // SAFETY: the pipe handle is open with READ_CONTROL (part of GENERIC_READ); only the
        // descriptor out pointer is requested and it is valid.
        let status = unsafe {
            GetSecurityInfo(
                self.pipe.raw(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&raw mut descriptor),
            )
        };

        status.ok().map_err(|error| io_error(&error))?;

        // SAFETY: GetSecurityInfo allocated the descriptor with LocalAlloc; only this guard
        // frees it.
        let owned: Option<LocalMemory> = unsafe { LocalMemory::new(descriptor.0) };
        let memory: LocalMemory = owned.ok_or_else(|| pipe_error(OsErrorKind::InvalidData))?;

        descriptor_to_sddl(&memory)
    } // End of fn dacl_sddl.

    /// Waits for a client, then accepts it only when it is `expected_client`; another process
    /// is disconnected and refused. Stops when `cancel` fires or when `watch` (the helper
    /// process) is signalled first.
    ///
    /// # Errors
    ///
    /// [`PipeError::WrongPeer`] for another client; [`PipeError::Os`] for a cancelled wait
    /// (kind `Cancelled`), an exited helper (kind `NotFound`) or a failed call.
    pub fn accept(
        self,
        expected_client: u32,
        watch: Option<&OwnedHandle>,
        cancel: &CancelToken,
    ) -> Result<PipeConnection, PipeError> {
        let pipe: HANDLE = self.pipe.raw();
        let connected: Result<u32, OsError> =
            overlapped_io(&self.pipe, &self.event, watch, cancel, |overlapped| {
                // SAFETY: `pipe` is this server's open pipe and `overlapped` (with its event)
                // stays alive until the operation completes or is cancelled and waited for.
                unsafe { ConnectNamedPipe(pipe, Some(overlapped)) }
            });

        connected?;

        let client: u32 = client_process_id(&self.pipe)?;
        let is_expected = client == expected_client;

        if is_expected {
            Ok(PipeConnection {
                pipe: self.pipe,
                event: self.event,
                peer: client,
            })
        } else {
            disconnect(&self.pipe);
            Err(PipeError::WrongPeer {
                expected: expected_client,
                found: client,
            })
        } // End of if is_expected.
    } // End of fn accept.
} // End of impl PipeServer.

/// The server end after the expected client connected.
#[derive(Debug)]
pub struct PipeConnection {
    pipe: OwnedHandle,
    event: OwnedHandle,
    peer: u32,
} // End of struct PipeConnection.

impl PipeConnection {
    /// The connected client's process id.
    #[must_use]
    pub fn peer_pid(&self) -> u32 {
        self.peer
    } // End of fn peer_pid.

    /// Sends one frame.
    ///
    /// # Errors
    ///
    /// [`PipeError::Oversized`] past `u32::MAX`; [`PipeError::Os`] for a broken pipe, a
    /// cancelled wait or a failed call.
    pub fn send(&self, body: &[u8], cancel: &CancelToken) -> Result<(), PipeError> {
        let frame: Vec<u8> = frame_of(body)?;
        let mut sent: usize = 0;

        loop {
            let rest: &[u8] = frame.get(sent..).unwrap_or_default();
            let is_complete = rest.is_empty();

            if is_complete {
                break Ok(());
            } // End of if is_complete.

            let written: u32 = self.write_some(rest, cancel)?;

            sent = advance(sent, written)?;
        } // End of loop sent.
    } // End of fn send.

    /// Receives one frame of at most `limit` bytes; a longer frame is refused from its header.
    ///
    /// # Errors
    ///
    /// [`PipeError::Oversized`]; [`PipeError::Os`] for a broken pipe, a cancelled wait or a
    /// failed call.
    pub fn receive(&self, limit: usize, cancel: &CancelToken) -> Result<Vec<u8>, PipeError> {
        let mut header = [0_u8; FRAME_HEADER_BYTES];

        self.read_exact(&mut header, cancel)?;

        let mut body: Vec<u8> = body_buffer(header, limit)?;

        self.read_exact(&mut body, cancel)?;
        Ok(body)
    } // End of fn receive.

    /// Fills `buffer` completely.
    fn read_exact(&self, buffer: &mut [u8], cancel: &CancelToken) -> Result<(), PipeError> {
        let mut filled: usize = 0;

        loop {
            let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) else {
                break Ok(());
            }; // End of let-else rest.
            let pipe: HANDLE = self.pipe.raw();
            let read: u32 = overlapped_io(&self.pipe, &self.event, None, cancel, |overlapped| {
                // SAFETY: `rest` is part of the caller's buffer, which outlives this call;
                // `overlapped_io` returns only after the read completed or was cancelled and
                // waited for, so the kernel never writes to it afterwards.
                unsafe { ReadFile(pipe, Some(rest), None, Some(overlapped)) }
            })?;

            filled = advance(filled, read)?;
        } // End of loop filled.
    } // End of fn read_exact.

    /// Writes part of `bytes`; returns how many were written.
    fn write_some(&self, bytes: &[u8], cancel: &CancelToken) -> Result<u32, PipeError> {
        let pipe: HANDLE = self.pipe.raw();
        let written: u32 = overlapped_io(&self.pipe, &self.event, None, cancel, |overlapped| {
            // SAFETY: `bytes` outlives this call, and `overlapped_io` returns only after the
            // write completed or was cancelled and waited for.
            unsafe { WriteFile(pipe, Some(bytes), None, Some(overlapped)) }
        })?;

        Ok(written)
    } // End of fn write_some.
} // End of impl PipeConnection.

/// The helper's end of the pipe.
#[derive(Debug)]
pub struct PipeClient {
    pipe: OwnedHandle,
    server: u32,
} // End of struct PipeClient.

impl PipeClient {
    /// Connects to `name` and accepts the server only when it is this process's parent.
    ///
    /// # Errors
    ///
    /// [`PipeError::BadName`], [`PipeError::WrongPeer`] or [`PipeError::Os`].
    pub fn connect(name: &str) -> Result<Self, PipeError> {
        let parent: u32 = parent_process_id()?;

        Self::connect_to(name, parent)
    } // End of fn connect.

    /// Connects to `name` and accepts the server only when it is `expected_server`. The
    /// connection is at identification level, so the server cannot impersonate this process.
    ///
    /// # Errors
    ///
    /// [`PipeError::BadName`], [`PipeError::WrongPeer`] or [`PipeError::Os`] (for example
    /// `NotFound` when no such pipe exists, `AccessDenied` when its DACL refuses this user).
    pub fn connect_to(name: &str, expected_server: u32) -> Result<Self, PipeError> {
        check_name(name)?;

        let pipe: OwnedHandle = open_pipe(name)?;
        let server: u32 = server_process_id(&pipe)?;
        let is_expected = server == expected_server;

        if is_expected {
            Ok(Self { pipe, server })
        } else {
            Err(PipeError::WrongPeer {
                expected: expected_server,
                found: server,
            })
        } // End of if is_expected.
    } // End of fn connect_to.

    /// The server's process id.
    #[must_use]
    pub fn server_pid(&self) -> u32 {
        self.server
    } // End of fn server_pid.

    /// True when the server's end of the pipe is closed (Candor cancelled, timed out or
    /// exited), read with a zero-byte `PeekNamedPipe` that neither blocks nor consumes data.
    /// Any failure counts as gone: a pipe that cannot be peeked cannot carry the answer either.
    #[must_use]
    pub fn is_server_gone(&self) -> bool {
        // SAFETY: the pipe handle is open for the life of `self`; no buffer is passed, so
        // nothing is read or written through a pointer.
        let peeked = unsafe { PeekNamedPipe(self.pipe.raw(), None, 0, None, None, None) };

        peeked.is_err()
    } // End of fn is_server_gone.

    /// Cancels every read or write blocked on this pipe, from another thread (`CancelIoEx` with
    /// no `OVERLAPPED`): the blocked `send` or `receive` returns an error, so a session watcher
    /// can end a session whose peer stays connected but silent. Nothing pending is not an
    /// error (`ERROR_NOT_FOUND`), so the result is not reported.
    pub fn interrupt_io(&self) {
        // SAFETY: the pipe handle is open for the life of `self`; no OVERLAPPED is passed, so
        // the call cancels this handle's pending requests and touches no memory of ours.
        let cancelled = unsafe { CancelIoEx(self.pipe.raw(), None) };

        // Dropped on purpose: ERROR_NOT_FOUND only means no I/O was pending at this moment.
        let _pending_or_not: windows::core::Result<()> = cancelled;
    } // End of fn interrupt_io.

    /// Sends one frame (blocking).
    ///
    /// # Errors
    ///
    /// [`PipeError::Oversized`] past `u32::MAX`; [`PipeError::Os`] for a failed write.
    pub fn send(&self, body: &[u8]) -> Result<(), PipeError> {
        let frame: Vec<u8> = frame_of(body)?;
        let mut sent: usize = 0;

        loop {
            let rest: &[u8] = frame.get(sent..).unwrap_or_default();
            let is_complete = rest.is_empty();

            if is_complete {
                break Ok(());
            } // End of if is_complete.

            let mut written: u32 = 0;

            // SAFETY: the pipe is open for writing (synchronous handle); `rest` and `written`
            // are valid for the call.
            let result =
                unsafe { WriteFile(self.pipe.raw(), Some(rest), Some(&raw mut written), None) };

            result.map_err(|error| io_error(&error))?;
            sent = advance(sent, written)?;
        } // End of loop sent.
    } // End of fn send.

    /// Receives one frame of at most `limit` bytes (blocking); a longer frame is refused from
    /// its header, before its body is read.
    ///
    /// # Errors
    ///
    /// [`PipeError::Oversized`]; [`PipeError::Os`] for a broken pipe or a failed read.
    pub fn receive(&self, limit: usize) -> Result<Vec<u8>, PipeError> {
        let mut header = [0_u8; FRAME_HEADER_BYTES];

        self.read_exact(&mut header)?;

        let mut body: Vec<u8> = body_buffer(header, limit)?;

        self.read_exact(&mut body)?;
        Ok(body)
    } // End of fn receive.

    /// Fills `buffer` completely (blocking).
    fn read_exact(&self, buffer: &mut [u8]) -> Result<(), PipeError> {
        let mut filled: usize = 0;

        loop {
            let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) else {
                break Ok(());
            }; // End of let-else rest.
            let mut read: u32 = 0;

            // SAFETY: the pipe is open for reading (synchronous handle); `rest` and `read` are
            // valid for the call.
            let result =
                unsafe { ReadFile(self.pipe.raw(), Some(rest), Some(&raw mut read), None) };

            result.map_err(|error| io_error(&error))?;
            filled = advance(filled, read)?;
        } // End of loop filled.
    } // End of fn read_exact.
} // End of impl PipeClient.

/// The process id of this process's parent (from a process snapshot).
///
/// # Errors
///
/// [`OsError`] with operation `PipeIo`: `NotFound` when this process is not in the snapshot.
pub fn parent_process_id() -> Result<u32, OsError> {
    let own: u32 = std::process::id();

    // SAFETY: TH32CS_SNAPPROCESS with process id 0 snapshots every process; no pointers.
    let created = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let raw: HANDLE = created.map_err(|error| io_error(&error))?;

    // SAFETY: the snapshot handle was just created for us and nothing else owns it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };
    let snapshot: OwnedHandle = owned.ok_or_else(|| pipe_error(OsErrorKind::InvalidData))?;
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX),
        ..Default::default()
    };

    // SAFETY: `entry` is a live PROCESSENTRY32W with dwSize set, as the call requires.
    let mut listed = unsafe { Process32FirstW(snapshot.raw(), &raw mut entry) };

    loop {
        let is_exhausted = listed.is_err();
        let is_own = entry.th32ProcessID == own;

        if is_exhausted {
            break Err(pipe_error(OsErrorKind::NotFound));
        } else if is_own {
            break Ok(entry.th32ParentProcessID);
        } // End of if is_exhausted.

        // SAFETY: same snapshot and entry; each call moves to the next process.
        listed = unsafe { Process32NextW(snapshot.raw(), &raw mut entry) };
    } // End of loop listed.
} // End of fn parent_process_id.

/// True when `name` is the Candor prefix plus 1 to 64 ASCII letters, digits or hyphens.
#[must_use]
pub fn is_candor_pipe_name(name: &str) -> bool {
    let suffix: Option<&str> = name.strip_prefix(PIPE_NAME_PREFIX);

    suffix.is_some_and(|rest| {
        let has_length = !rest.is_empty() && rest.len() <= MAX_NAME_SUFFIX;
        let has_safe_characters = rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');

        has_length && has_safe_characters
    })
} // End of fn is_candor_pipe_name.

/// Refuses a name outside the Candor prefix.
fn check_name(name: &str) -> Result<(), PipeError> {
    let is_valid = is_candor_pipe_name(name);

    if is_valid {
        Ok(())
    } else {
        Err(PipeError::BadName)
    } // End of if is_valid.
} // End of fn check_name.

/// A new random pipe name from the system RNG.
fn random_pipe_name() -> Result<String, OsError> {
    let mut bytes = [0_u8; RANDOM_NAME_BYTES];

    // SAFETY: no algorithm handle with the system-preferred flag; `bytes` is a valid buffer.
    let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    let is_failed = status.is_err();

    if is_failed {
        return Err(pipe_error(OsErrorKind::Other).with_code(status.0));
    } // End of if is_failed.

    let mut name = String::with_capacity(PIPE_NAME_PREFIX.len() + RANDOM_NAME_BYTES * 2);

    name.push_str(PIPE_NAME_PREFIX);
    for byte in bytes {
        // Writing to a String cannot fail, so the result is deliberately ignored.
        let _: std::fmt::Result = write!(name, "{byte:02x}");
    } // End of for byte.

    Ok(name)
} // End of fn random_pipe_name.

/// A self-relative descriptor whose protected DACL grants read and write to `sid` only.
fn descriptor_for_user(sid: &str) -> Result<LocalMemory, OsError> {
    let sddl: String = format!("{DACL_TEMPLATE_START}{sid})");
    let wide: Vec<u16> = to_wide_nul(OsStr::new(&sddl));
    let mut descriptor = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `wide` is a NUL-terminated SDDL string alive for the call; `descriptor` is a
    // valid out pointer.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &raw mut descriptor,
            None,
        )
    };

    converted.map_err(|error| io_error(&error))?;

    // SAFETY: the call allocated the descriptor with LocalAlloc; only this guard frees it.
    let owned: Option<LocalMemory> = unsafe { LocalMemory::new(descriptor.0) };

    owned.ok_or_else(|| pipe_error(OsErrorKind::InvalidData))
} // End of fn descriptor_for_user.

/// The DACL part of a descriptor as SDDL.
fn descriptor_to_sddl(descriptor: &LocalMemory) -> Result<String, OsError> {
    let mut text = PWSTR::null();

    // SAFETY: `descriptor` is a valid security descriptor owned by the guard; `text` is a
    // valid out pointer.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            PSECURITY_DESCRIPTOR(descriptor.as_ptr()),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            None,
        )
    };

    converted.map_err(|error| io_error(&error))?;

    // SAFETY: the call allocated `text` with LocalAlloc; only this guard frees it.
    let owned: Option<LocalMemory> = unsafe { LocalMemory::new(text.0.cast()) };
    let memory: LocalMemory = owned.ok_or_else(|| pipe_error(OsErrorKind::InvalidData))?;
    let wide = PWSTR(memory.as_ptr().cast());

    // SAFETY: `wide` is the NUL-terminated string the call produced, alive while `memory` is.
    let decoded = unsafe { wide.to_string() };

    decoded.map_err(|_| pipe_error(OsErrorKind::InvalidData))
} // End of fn descriptor_to_sddl.

/// Creates the one-instance, local-only, overlapped pipe with `descriptor`.
fn create_pipe(name: &str, descriptor: &LocalMemory) -> Result<OwnedHandle, OsError> {
    let wide: Vec<u16> = to_wide_nul(OsStr::new(name));
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: false.into(),
    };
    let open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    // SAFETY: `wide` is a NUL-terminated name and `attributes` points to a valid descriptor;
    // both outlive the call.
    let raw: HANDLE = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            open_mode,
            pipe_mode,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            Some(&raw const attributes),
        )
    };

    own_or_last_error(raw)
} // End of fn create_pipe.

/// Opens the client end at identification level, for synchronous reads and writes.
fn open_pipe(name: &str) -> Result<OwnedHandle, OsError> {
    let wide: Vec<u16> = to_wide_nul(OsStr::new(name));
    let access: u32 = GENERIC_READ.0 | GENERIC_WRITE.0;

    // SAFETY: `wide` is a NUL-terminated name alive for the call; no template handle.
    let opened = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            None,
        )
    };
    let raw: HANDLE = opened.map_err(|error| io_error(&error))?;

    // SAFETY: CreateFileW just returned this handle to us; nothing else owns it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| pipe_error(OsErrorKind::InvalidData))
} // End of fn open_pipe.

/// Owns `raw`, or turns the thread's last error into an [`OsError`].
fn own_or_last_error(raw: HANDLE) -> Result<OwnedHandle, OsError> {
    // SAFETY: `raw` was just returned by a create call; nothing else owns it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| {
        // SAFETY: reads the calling thread's last error, set by the failed create call.
        let code = unsafe { GetLastError() };

        from_win32(OsOperation::PipeIo, OsTarget::System, code.0)
    })
} // End of fn own_or_last_error.

/// A manual-reset event, initially not signalled, for overlapped I/O.
fn new_event() -> Result<OwnedHandle, OsError> {
    // SAFETY: an unnamed event with default security; no pointers are passed.
    let created = unsafe { CreateEventW(None, true, false, None) };
    let raw: HANDLE = created.map_err(|error| io_error(&error))?;

    // SAFETY: the event was just created for us and nothing else owns it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| pipe_error(OsErrorKind::InvalidData))
} // End of fn new_event.

/// The connected client's process id.
fn client_process_id(pipe: &OwnedHandle) -> Result<u32, OsError> {
    let mut pid: u32 = 0;

    // SAFETY: `pipe` is a connected server pipe; `pid` is a valid out pointer.
    let read = unsafe { GetNamedPipeClientProcessId(pipe.raw(), &raw mut pid) };

    read.map_err(|error| io_error(&error))?;
    Ok(pid)
} // End of fn client_process_id.

/// The server's process id, seen from the client end.
fn server_process_id(pipe: &OwnedHandle) -> Result<u32, OsError> {
    let mut pid: u32 = 0;

    // SAFETY: `pipe` is an open client pipe; `pid` is a valid out pointer.
    let read = unsafe { GetNamedPipeServerProcessId(pipe.raw(), &raw mut pid) };

    read.map_err(|error| io_error(&error))?;
    Ok(pid)
} // End of fn server_process_id.

/// Disconnects a refused client; the server is dropped right after.
fn disconnect(pipe: &OwnedHandle) {
    // SAFETY: `pipe` is a server pipe owned by the caller.
    let disconnected = unsafe { DisconnectNamedPipe(pipe.raw()) };

    // The handle closes right after, which disconnects the client anyway.
    drop(disconnected);
} // End of fn disconnect.

/// Starts one overlapped operation with `start` and waits for it (an already connected pipe
/// client counts as done), checking `cancel` (and
/// `watch`) every [`WAIT_SLICE_MS`]. Returns the bytes transferred. On cancellation or any
/// wait failure the operation is cancelled and waited for before returning, so the kernel no
/// longer touches the `OVERLAPPED` or the caller's buffer.
fn overlapped_io<F>(
    pipe: &OwnedHandle,
    event: &OwnedHandle,
    watch: Option<&OwnedHandle>,
    cancel: &CancelToken,
    start: F,
) -> Result<u32, OsError>
where
    F: FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
{
    let mut overlapped = OVERLAPPED {
        hEvent: event.raw(),
        ..Default::default()
    };

    // SAFETY: `event` is an open event handle.
    let reset = unsafe { ResetEvent(event.raw()) };

    reset.map_err(|error| io_error(&error))?;

    match start(&raw mut overlapped) {
        Ok(()) => overlapped_result(pipe, &overlapped, false),
        // A client that connected before `ConnectNamedPipe` was called: nothing was queued, so
        // there is no overlapped result to read.
        Err(error) if is_code(&error, ERROR_PIPE_CONNECTED.0) => Ok(0),
        Err(error) if is_code(&error, ERROR_IO_PENDING.0) => {
            wait_for_completion(pipe, event, watch, cancel, &overlapped)
        }
        Err(error) => Err(io_error(&error)),
    } // End of match start.
} // End of fn overlapped_io.

/// Waits for a pending operation in slices; see [`overlapped_io`].
fn wait_for_completion(
    pipe: &OwnedHandle,
    event: &OwnedHandle,
    watch: Option<&OwnedHandle>,
    cancel: &CancelToken,
    overlapped: &OVERLAPPED,
) -> Result<u32, OsError> {
    let handles: Vec<HANDLE> = std::iter::once(event.raw())
        .chain(watch.map(OwnedHandle::raw))
        .collect();
    let watch_signalled = WAIT_EVENT(WAIT_OBJECT_0.0 + 1);

    loop {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            abandon(pipe, overlapped);
            break Err(OsError::cancelled(OsOperation::PipeIo, OsTarget::System));
        } // End of if is_cancelled.

        // SAFETY: every handle in `handles` is open for the duration of the call.
        let waited: WAIT_EVENT = unsafe { WaitForMultipleObjects(&handles, false, WAIT_SLICE_MS) };

        if waited == WAIT_OBJECT_0 {
            break overlapped_result(pipe, overlapped, false);
        } else if waited == WAIT_TIMEOUT {
            continue;
        } else if waited == watch_signalled {
            abandon(pipe, overlapped);
            break Err(pipe_error(OsErrorKind::NotFound));
        } // End of if waited.

        // SAFETY: reads the calling thread's last error, set by the failed wait.
        let code = unsafe { GetLastError() };

        abandon(pipe, overlapped);
        break Err(from_win32(OsOperation::PipeIo, OsTarget::System, code.0));
    } // End of loop waited.
} // End of fn wait_for_completion.

/// The bytes a finished operation transferred.
fn overlapped_result(
    pipe: &OwnedHandle,
    overlapped: &OVERLAPPED,
    wait: bool,
) -> Result<u32, OsError> {
    let mut transferred: u32 = 0;

    // SAFETY: `overlapped` belongs to an operation started on `pipe`; `transferred` is a valid
    // out pointer.
    let result = unsafe { GetOverlappedResult(pipe.raw(), overlapped, &raw mut transferred, wait) };

    result.map_err(|error| io_error(&error))?;
    Ok(transferred)
} // End of fn overlapped_result.

/// Cancels a pending operation and waits until the kernel released its `OVERLAPPED`.
fn abandon(pipe: &OwnedHandle, overlapped: &OVERLAPPED) {
    // SAFETY: `overlapped` belongs to an operation started on `pipe`.
    let cancelled = unsafe { CancelIoEx(pipe.raw(), Some(overlapped)) };

    // Cancelling an operation that just finished fails harmlessly; the wait below covers both.
    drop(cancelled);

    // The operation's own outcome no longer matters; the wait only guarantees completion.
    let finished: Result<u32, OsError> = overlapped_result(pipe, overlapped, true);

    drop(finished);
} // End of fn abandon.

/// The frame of `body`: its length header, then the body.
fn frame_of(body: &[u8]) -> Result<Vec<u8>, PipeError> {
    let length: u32 = u32::try_from(body.len()).map_err(|_| PipeError::Oversized {
        size: u64::try_from(body.len()).unwrap_or(u64::MAX),
        limit: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
    })?;
    let mut frame: Vec<u8> = Vec::with_capacity(FRAME_HEADER_BYTES + body.len());

    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(body);
    Ok(frame)
} // End of fn frame_of.

/// A zeroed body buffer for the length in `header`, or `Oversized` past `limit`.
fn body_buffer(header: [u8; FRAME_HEADER_BYTES], limit: usize) -> Result<Vec<u8>, PipeError> {
    let announced: u32 = u32::from_le_bytes(header);
    let size: u64 = u64::from(announced);
    let length: Option<usize> = usize::try_from(announced)
        .ok()
        .filter(|length| *length <= limit);

    match length {
        Some(length) => Ok(vec![0; length]),
        None => Err(PipeError::Oversized { size, limit }),
    } // End of match length.
} // End of fn body_buffer.

/// `position + transferred`, failing on a zero-byte transfer (the peer closed the pipe).
fn advance(position: usize, transferred: u32) -> Result<usize, PipeError> {
    let step: usize = usize::try_from(transferred).unwrap_or(0);
    let is_closed = step == 0;

    if is_closed {
        return Err(PipeError::Os(from_win32(
            OsOperation::PipeIo,
            OsTarget::System,
            ERROR_BROKEN_PIPE.0,
        )));
    } // End of if is_closed.

    Ok(position.saturating_add(step))
} // End of fn advance.

/// True when `error` wraps the Win32 code `code`.
fn is_code(error: &windows::core::Error, code: u32) -> bool {
    crate::error::win32_from_hresult(error.code().0) == Some(code)
} // End of fn is_code.

/// A `PipeIo` error from a `windows` crate error.
fn io_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::PipeIo, OsTarget::System, error)
} // End of fn io_error.

/// A `PipeIo` error of `kind`.
fn pipe_error(kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::PipeIo, OsTarget::System, kind)
} // End of fn pipe_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_outside_the_prefix_are_refused() {
        assert!(is_candor_pipe_name(r"\\.\pipe\candor-0123abcd"));
        assert!(!is_candor_pipe_name(r"\\.\pipe\other"));
        assert!(!is_candor_pipe_name(r"\\.\pipe\candor-"));
        assert!(!is_candor_pipe_name(r"\\.\pipe\candor-a\..\x"));
        assert!(!is_candor_pipe_name(r"\\server\pipe\candor-abc"));
        assert!(!is_candor_pipe_name(r"C:\Users\me\candor-abc"));
        assert!(matches!(
            PipeServer::create_named(r"\\.\pipe\x"),
            Err(PipeError::BadName)
        ));
    } // End of fn names_outside_the_prefix_are_refused.

    #[test]
    fn random_names_are_distinct_and_valid() {
        let first: String = random_pipe_name().unwrap();
        let second: String = random_pipe_name().unwrap();

        assert_ne!(first, second);
        assert!(is_candor_pipe_name(&first));
        assert_eq!(first.len(), PIPE_NAME_PREFIX.len() + 32);
    } // End of fn random_names_are_distinct_and_valid.

    #[test]
    fn oversized_header_is_refused_before_the_body() {
        let header: [u8; 4] = 1025_u32.to_le_bytes();

        assert!(matches!(
            body_buffer(header, 1024),
            Err(PipeError::Oversized {
                size: 1025,
                limit: 1024
            })
        ));
        assert_eq!(
            body_buffer(1024_u32.to_le_bytes(), 1024).unwrap().len(),
            1024
        );
    } // End of fn oversized_header_is_refused_before_the_body.

    #[test]
    fn frames_carry_a_little_endian_length() {
        let frame: Vec<u8> = frame_of(b"abc").unwrap();

        assert_eq!(frame, vec![3, 0, 0, 0, b'a', b'b', b'c']);
    } // End of fn frames_carry_a_little_endian_length.
} // End of mod tests.
