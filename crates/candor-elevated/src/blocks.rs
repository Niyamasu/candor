//! Serves aligned block reads of one read-only volume or read-only attached virtual disk
//! (part H.2.5).
//!
//! Flow: the target is checked again with `elevation::recovery_ops` (a volume GUID path, or an
//! existing local `.vhd`/`.vhdx` file resolved through its links); a volume is opened with
//! `raw_volume::open_volume` (read access only), a virtual disk is attached read-only without a
//! drive letter and its disk opened the same way; the first response is `Done` with the
//! session info (sector size and size); then each `BlockRequest::Read` gets one `BlockReply`
//! until `BlockRequest::End` arrives, Candor's end of the pipe closes, or no request arrives
//! for [`crate::watch::IDLE_LIMIT`] (a watcher thread fires the cancel token and interrupts the
//! blocked read). Nothing here ever writes to the source.

use candor_core::elevation::blocks::{
    BLOCK_REQUEST_BYTES, BlockRefusal, BlockReply, BlockRequest, BlockSessionInfo,
    decode_block_request, encode_block_reply, encode_session_info,
};
use candor_core::elevation::recovery_ops::{CheckedBlockSource, check_block_source};
use candor_core::elevation::{
    BlockServeSource, ElevatedOutcome, ElevatedResponse, PROTOCOL_VERSION,
};
use candor_os::{BlockError, BlockSource, CancelToken, OsError};
use candor_os_windows::pipe::PipeClient;
use candor_os_windows::raw_volume::{RawVolume, open_volume};
use candor_os_windows::virtual_disk::{AttachedVirtualDisk, attach_read_only};

use crate::HelperExit;
use crate::watch::{IDLE_LIMIT, SessionWatch, run_watched};

/// An opened block source; the volume handle closes before the virtual disk detaches.
struct OpenedSource {
    /// The read-only volume or disk.
    volume: RawVolume,
    /// The attached virtual disk, for a VHD/VHDX source.
    _disk: Option<AttachedVirtualDisk>,
} // End of struct OpenedSource.

/// How a serve loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeEnd {
    /// The client sent `End`.
    Ended,
    /// The pipe closed or the session was cancelled.
    Closed,
    /// A frame was malformed or a reply could not be sent.
    Failed,
} // End of enum ServeEnd.

/// One side of the block conversation (the pipe in production, a fake in tests).
pub trait BlockChannel {
    /// Receives one request frame of at most `limit` bytes; `None` once the pipe is closed.
    fn receive_request(&self, limit: usize) -> Option<Vec<u8>>;

    /// Sends one reply frame.
    ///
    /// # Errors
    ///
    /// [`OsError`] when the pipe fails.
    fn send_reply(&self, frame: &[u8]) -> Result<(), OsError>;
} // End of trait BlockChannel.

impl BlockChannel for PipeClient {
    fn receive_request(&self, limit: usize) -> Option<Vec<u8>> {
        // A failed receive means the pipe broke (Candor ended or exited): the session is over.
        self.receive(limit).ok()
    } // End of fn receive_request.

    fn send_reply(&self, frame: &[u8]) -> Result<(), OsError> {
        self.send(frame)
            .map_err(candor_os_windows::pipe::PipeError::into_os_error)
    } // End of fn send_reply.
} // End of impl BlockChannel for PipeClient.

/// Opens `source` read-only, answers with the session info, then serves block reads.
#[must_use]
pub fn serve(client: &PipeClient, source: &BlockServeSource) -> HelperExit {
    let Ok(checked) = check_block_source(source) else {
        return crate::streams::refuse(client, refusal_reason());
    }; // End of let-else checked.

    match open_source(&checked) {
        Ok(mut opened) => serve_opened(client, &mut opened.volume),
        Err(error) => send_failure(client, error.code()),
    } // End of match open_source.
} // End of fn serve.

/// The refusal sent for a target the checks refused.
fn refusal_reason() -> candor_core::elevation::RefusalReason {
    candor_core::elevation::RefusalReason::OutOfRange
} // End of fn refusal_reason.

/// Opens a checked source read-only (a virtual disk is attached read-only first).
fn open_source(checked: &CheckedBlockSource) -> Result<OpenedSource, OsError> {
    match checked {
        CheckedBlockSource::Volume(volume) => Ok(OpenedSource {
            volume: open_volume(volume)?,
            _disk: None,
        }),
        CheckedBlockSource::VirtualDisk(path) => {
            let disk: AttachedVirtualDisk = attach_read_only(path)?;
            let volume: RawVolume = open_volume(disk.physical_path())?;

            Ok(OpenedSource {
                volume,
                _disk: Some(disk),
            })
        }
        _ => Err(OsError::new(
            candor_os::OsOperation::ReadRawVolume,
            candor_os::OsTarget::System,
            candor_os::OsErrorKind::Unsupported,
        )),
    } // End of match checked.
} // End of fn open_source.

/// Sends the session info, then serves reads while a watcher cancels once Candor is gone.
fn serve_opened(client: &PipeClient, source: &mut dyn BlockSource) -> HelperExit {
    let answered: HelperExit = send_session_info(client, source);
    let is_answered = answered == HelperExit::Answered;

    if !is_answered {
        return answered;
    } // End of if not is_answered.

    let end: ServeEnd = run_watched(client, IDLE_LIMIT, |watch| {
        let channel = ActiveChannel {
            inner: client,
            watch,
        };

        serve_reads(&channel, source, watch.cancel_token())
    }); // End of closure watched reads.

    exit_of(end)
} // End of fn serve_opened.

/// A channel that records each received request and sent reply as session activity.
struct ActiveChannel<'a> {
    /// The real channel.
    inner: &'a dyn BlockChannel,
    /// The session's watch.
    watch: &'a SessionWatch,
} // End of struct ActiveChannel.

impl BlockChannel for ActiveChannel<'_> {
    fn receive_request(&self, limit: usize) -> Option<Vec<u8>> {
        let received: Option<Vec<u8>> = self.inner.receive_request(limit);

        self.watch.touch();
        received
    } // End of fn receive_request.

    fn send_reply(&self, frame: &[u8]) -> Result<(), OsError> {
        let sent: Result<(), OsError> = self.inner.send_reply(frame);

        self.watch.touch();
        sent
    } // End of fn send_reply.
} // End of impl BlockChannel for ActiveChannel.

/// The helper exit of a finished serve loop.
fn exit_of(end: ServeEnd) -> HelperExit {
    match end {
        ServeEnd::Ended | ServeEnd::Closed => HelperExit::Answered,
        ServeEnd::Failed => HelperExit::Failed,
    } // End of match end.
} // End of fn exit_of.

/// The first response: `Done` carrying the sector size and size.
fn send_session_info(client: &PipeClient, source: &dyn BlockSource) -> HelperExit {
    let info = BlockSessionInfo {
        sector_size: source.sector_size(),
        total_bytes: source.total_bytes(),
    };
    let answer: ElevatedResponse = response(ElevatedOutcome::Done {
        exit_code: None,
        stdout: encode_session_info(&info),
    });

    crate::streams::send_response(client, &answer)
} // End of fn send_session_info.

/// Answers read requests until `End`, a closed pipe, cancellation or a bad frame.
pub fn serve_reads(
    channel: &dyn BlockChannel,
    source: &mut dyn BlockSource,
    cancel: &CancelToken,
) -> ServeEnd {
    loop {
        let is_cancelled = cancel.is_cancelled();

        if is_cancelled {
            break ServeEnd::Closed;
        } // End of if is_cancelled.

        let Some(frame) = channel.receive_request(BLOCK_REQUEST_BYTES) else {
            break ServeEnd::Closed;
        }; // End of let-else frame.
        let Ok(request) = decode_block_request(&frame) else {
            break ServeEnd::Failed;
        }; // End of let-else request.
        let BlockRequest::Read { offset, length } = request else {
            break ServeEnd::Ended;
        }; // End of let-else Read.
        let reply: BlockReply = read_reply(source, offset, length);
        let sent: Result<(), OsError> = channel.send_reply(&encode_block_reply(&reply));

        if sent.is_err() {
            break ServeEnd::Closed;
        } // End of if sent failed.
    } // End of loop request.
} // End of fn serve_reads.

/// Reads `length` bytes at `offset` and builds the reply (a refusal or failure, never a panic).
fn read_reply(source: &mut dyn BlockSource, offset: u64, length: u32) -> BlockReply {
    let Ok(size) = usize::try_from(length) else {
        return BlockReply::Refused(BlockRefusal::TooLarge);
    }; // End of let-else size.
    let mut bytes: Vec<u8> = vec![0; size];

    match source.read_at(offset, &mut bytes) {
        Ok(()) => BlockReply::Data(bytes),
        Err(error) => reply_of_error(&error),
    } // End of match read_at.
} // End of fn read_reply.

/// The reply for a failed read.
fn reply_of_error(error: &BlockError) -> BlockReply {
    match error {
        BlockError::OutOfRange { .. } => BlockReply::Refused(BlockRefusal::OutOfRange),
        BlockError::Misaligned { .. } => BlockReply::Refused(BlockRefusal::Misaligned),
        BlockError::TooLarge { .. } => BlockReply::Refused(BlockRefusal::TooLarge),
        BlockError::Device { os_code } => BlockReply::Failed { os_code: *os_code },
        _ => BlockReply::Failed { os_code: None },
    } // End of match error.
} // End of fn reply_of_error.

/// Sends a `Failed` response (the source could not be opened).
fn send_failure(client: &PipeClient, os_code: Option<i32>) -> HelperExit {
    let answer: ElevatedResponse = response(ElevatedOutcome::Failed { os_code });

    crate::streams::send_response(client, &answer)
} // End of fn send_failure.

/// A response of this protocol version.
fn response(outcome: ElevatedOutcome) -> ElevatedResponse {
    ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome,
    }
} // End of fn response.

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::time::Instant;

    use candor_core::elevation::blocks::{decode_block_reply, encode_block_request};
    use candor_core::elevation::{RefusalReason, decode_response};
    use candor_core::recovery::pipe_source::PipeBlockSource;
    use candor_os::{ElevatedLink, ElevatedSessions, MemorySource, OsErrorKind, WideText};
    use candor_os_windows::elevation::PipeLink;
    use candor_os_windows::image_file::open_image_file;
    use candor_os_windows::pipe::{PipeConnection, PipeServer};

    const GUID_PATH: &str = r"\\?\Volume{0a1b2c3d-4e5f-6789-abcd-ef0123456789}\";

    /// A scripted channel: queued requests in, replies recorded.
    #[derive(Default)]
    struct ScriptChannel {
        requests: RefCell<VecDeque<Vec<u8>>>,
        replies: RefCell<Vec<Vec<u8>>>,
    }

    impl BlockChannel for ScriptChannel {
        fn receive_request(&self, _limit: usize) -> Option<Vec<u8>> {
            self.requests.borrow_mut().pop_front()
        }

        fn send_reply(&self, frame: &[u8]) -> Result<(), OsError> {
            self.replies.borrow_mut().push(frame.to_vec());
            Ok(())
        }
    }

    fn script(requests: &[BlockRequest]) -> ScriptChannel {
        let channel = ScriptChannel::default();
        for request in requests {
            channel
                .requests
                .borrow_mut()
                .push_back(encode_block_request(request));
        }
        channel
    }

    #[test]
    fn reads_are_answered_until_end_and_the_source_is_unchanged() {
        let bytes: Vec<u8> = (0..4096_u32).map(|index| (index % 253) as u8).collect();
        let mut source = MemorySource::new(bytes.clone());
        let channel = script(&[
            BlockRequest::Read {
                offset: 100,
                length: 50,
            },
            BlockRequest::Read {
                offset: 4090,
                length: 50,
            },
            BlockRequest::End,
            BlockRequest::Read {
                offset: 0,
                length: 1,
            },
        ]);

        let end = serve_reads(&channel, &mut source, &CancelToken::new());
        let replies = channel.replies.borrow();

        assert_eq!(end, ServeEnd::Ended);
        assert_eq!(replies.len(), 2);
        assert_eq!(
            decode_block_reply(&replies[0], 50).unwrap(),
            BlockReply::Data(bytes[100..150].to_vec())
        );
        assert_eq!(
            decode_block_reply(&replies[1], 50).unwrap(),
            BlockReply::Refused(BlockRefusal::OutOfRange)
        );
        assert_eq!(source.bytes(), bytes.as_slice());
    }

    #[test]
    fn a_closed_pipe_a_bad_frame_or_cancellation_end_the_loop() {
        let mut source = MemorySource::new(vec![0; 512]);
        let closed = script(&[]);
        let bad = ScriptChannel::default();
        bad.requests.borrow_mut().push_back(vec![9; 13]);
        let cancelled = script(&[BlockRequest::Read {
            offset: 0,
            length: 1,
        }]);
        let cancel = CancelToken::new();
        cancel.cancel();

        assert_eq!(
            serve_reads(&closed, &mut source, &CancelToken::new()),
            ServeEnd::Closed
        );
        assert_eq!(
            serve_reads(&bad, &mut source, &CancelToken::new()),
            ServeEnd::Failed
        );
        assert_eq!(
            serve_reads(&cancelled, &mut source, &cancel),
            ServeEnd::Closed
        );
        assert!(cancelled.replies.borrow().is_empty());
    }

    #[test]
    fn device_failures_keep_their_code() {
        let reply = reply_of_error(&BlockError::Device { os_code: Some(23) });

        assert_eq!(reply, BlockReply::Failed { os_code: Some(23) });
    }

    #[test]
    fn every_target_refusal_has_its_own_text_in_recovery_ftl() {
        use candor_core::elevation::recovery_ops::RecoveryTargetRefusal;
        use fluent_bundle::{FluentArgs, FluentBundle, FluentResource};

        let source = include_str!("../../../i18n/en-US/recovery.ftl");
        let resource = FluentResource::try_new(source.to_owned()).unwrap();
        let language: unic_langid::LanguageIdentifier = "en-US".parse().unwrap();
        let mut bundle = FluentBundle::new(vec![language]);
        bundle.set_use_isolating(false);
        bundle.add_resource(resource).unwrap();
        let message = bundle.get_message("recovery-target-refused").unwrap();
        let pattern = message.value().unwrap();
        let mut texts = Vec::new();
        for refusal in [
            RecoveryTargetRefusal::NotVolumeGuidPath,
            RecoveryTargetRefusal::NotLocalPath,
            RecoveryTargetRefusal::NotVirtualDiskFile,
            RecoveryTargetRefusal::ImageMissing,
            RecoveryTargetRefusal::DestinationExists,
            RecoveryTargetRefusal::DestinationFolderMissing,
            RecoveryTargetRefusal::DestinationOnSourceVolume,
            RecoveryTargetRefusal::DestinationVolumeUnknown,
        ] {
            let mut args = FluentArgs::new();
            args.set("reason", refusal.selector());
            let mut errors = Vec::new();
            let text = bundle.format_pattern(pattern, Some(&args), &mut errors);
            assert!(errors.is_empty(), "{errors:?}");
            texts.push(text.into_owned());
        }
        texts.sort();
        texts.dedup();
        assert_eq!(texts.len(), 8, "each refusal has its own variant");
        for id in [
            "recovery-elevation-block-reads-operation",
            "recovery-elevation-block-reads-why",
            "recovery-recycle-restore-exists",
            "recovery-recycle-restore-changed",
        ] {
            assert!(bundle.has_message(id), "{id}");
        }
    }

    /// Hands out one already accepted pipe link.
    struct OneLink(std::sync::Mutex<Option<PipeLink>>);

    impl ElevatedSessions for OneLink {
        fn open_session(
            &self,
            request: &[u8],
            _cancel: &CancelToken,
        ) -> Result<Box<dyn ElevatedLink>, OsError> {
            let mut link = self.0.lock().unwrap().take().unwrap();
            link.send(request)?;
            Ok(Box::new(link))
        }
    }

    fn sandbox(name: &str) -> Option<candor_testkit::Sandbox> {
        match candor_testkit::Sandbox::new(name) {
            Ok(created) => Some(created),
            Err(candor_testkit::SandboxError::RootNotSet) => None,
            Err(other) => panic!("cannot create sandbox {name}: {other}"),
        }
    }

    /// The helper side on a thread: receive the request, then the real serve loop over `image`.
    fn helper_thread(name: String, image: PathBuf) -> std::thread::JoinHandle<HelperExit> {
        std::thread::spawn(move || {
            let client = PipeClient::connect_to(&name, std::process::id()).unwrap();
            let request = client.receive(64 * 1024).unwrap();
            let decoded = candor_core::elevation::decode_request(&request).unwrap();
            assert!(matches!(
                decoded.operation,
                candor_core::elevation::ElevatedOperation::ServeBlockReads { .. }
            ));
            let mut source = open_image_file(&image).unwrap();
            serve_opened(&client, &mut source)
        })
    }

    /// Opens a `PipeBlockSource` over a real in-process pipe pair serving `image`.
    fn open_over_pipe(image: PathBuf) -> (PipeBlockSource, std::thread::JoinHandle<HelperExit>) {
        let server = PipeServer::create().unwrap();
        let helper = helper_thread(server.name().to_owned(), image);
        let cancel = CancelToken::new();
        let connection: PipeConnection = server.accept(std::process::id(), None, &cancel).unwrap();
        let sessions = OneLink(std::sync::Mutex::new(Some(PipeLink::new(
            connection,
            cancel.clone(),
        ))));
        let volume = BlockServeSource::Volume {
            volume: WideText::from_str_units(GUID_PATH),
        };
        let source = PipeBlockSource::open(&sessions, volume, &cancel).unwrap();
        (source, helper)
    }

    #[test]
    fn a_pipe_block_source_reads_a_sandbox_image_byte_exact_over_a_real_pipe() {
        let Some(sandbox) = sandbox("p4-blocks-pipe-exact") else {
            return;
        };
        let image = sandbox.path().join("image.bin");
        let bytes: Vec<u8> = (0..(1_u32 << 20))
            .map(|index| (index * 7 % 251) as u8)
            .collect();
        std::fs::write(&image, &bytes).unwrap();

        let (mut source, helper) = open_over_pipe(image.clone());
        let mut buffer = vec![0_u8; 64 * 1024];
        source.read_at(4096, &mut buffer).unwrap();
        assert_eq!(buffer, bytes[4096..4096 + 64 * 1024]);
        let mut past_end = vec![0_u8; 512];
        assert!(matches!(
            source.read_at(1 << 20, &mut past_end),
            Err(BlockError::OutOfRange { .. })
        ));
        source.end().unwrap();
        assert_eq!(helper.join().unwrap(), HelperExit::Answered);
        assert_eq!(std::fs::read(&image).unwrap(), bytes);
    }

    #[test]
    fn a_refused_target_answers_with_a_refusal() {
        let decoded = refusal_reason();
        assert_eq!(decoded, RefusalReason::OutOfRange);
        let bad = BlockServeSource::Volume {
            volume: WideText::from_str_units(r"\\.\C:"),
        };
        assert!(check_block_source(&bad).is_err());
        let failure = OsError::new(
            candor_os::OsOperation::ReadRawVolume,
            candor_os::OsTarget::System,
            OsErrorKind::NeedsElevation,
        );
        assert_eq!(failure.code(), None);
        let answer = response(ElevatedOutcome::Failed { os_code: Some(5) });
        let bytes = candor_core::elevation::encode_response(&answer).unwrap();
        assert_eq!(decode_response(&bytes).unwrap(), answer);
    }

    /// Block-read throughput over the real pipe pair (D10): prints MB/s for 64 KiB, 1 MiB and
    /// 4 MiB reads of a 256 MiB sandbox image.
    #[test]
    fn block_read_throughput_over_the_helper_pipe() {
        let Some(sandbox) = sandbox("p4-blocks-throughput") else {
            return;
        };
        let image = sandbox.path().join("throughput.bin");
        let total: usize = 256 << 20;
        let chunk: Vec<u8> = (0..(1_u32 << 20))
            .map(|index| (index % 249) as u8)
            .collect();
        let mut bytes = Vec::with_capacity(total);
        while bytes.len() < total {
            bytes.extend_from_slice(&chunk);
        }
        std::fs::write(&image, &bytes).unwrap();
        drop(bytes);

        for read_size in [64 << 10, 1 << 20, 4 << 20] {
            let (mut source, helper) = open_over_pipe(image.clone());
            let mut buffer = vec![0_u8; read_size];
            let started = Instant::now();
            let mut offset: u64 = 0;
            while offset < total as u64 {
                source.read_at(offset, &mut buffer).unwrap();
                offset += read_size as u64;
            }
            let seconds = started.elapsed().as_secs_f64();
            source.end().unwrap();
            assert_eq!(helper.join().unwrap(), HelperExit::Answered);
            let mib_per_second = (total as f64 / (1 << 20) as f64) / seconds;
            eprintln!(
                "THROUGHPUT read_size={} KiB total=256 MiB seconds={seconds:.3} MiB/s={mib_per_second:.1}",
                read_size >> 10
            );
        }
    }
}
