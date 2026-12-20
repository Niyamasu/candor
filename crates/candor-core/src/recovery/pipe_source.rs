//! A `BlockSource` served by the elevated helper over its pipe (aligned block reads; the
//! parsers stay unelevated, part H.2.5).
//!
//! [`PipeBlockSource::open`] checks the target with `elevation::recovery_ops` (a bad target
//! never costs a UAC prompt), starts one helper session with a `ServeBlockReads` request and
//! reads the session info from the first response's `Done` output. Each read is one binary
//! `BlockRequest::Read` frame and one `BlockReply` frame (`elevation::blocks`). Ranges the
//! helper would refuse are refused here first, without a round trip. Dropping the source sends
//! `BlockRequest::End`, so the helper closes the volume and exits.

use candor_os::{
    BlockError, BlockSource, CancelToken, ElevatedLink, ElevatedSessions, MAX_BLOCK_READ_BYTES,
    OsError, OsErrorKind, OsOperation, OsTarget,
};

use crate::elevation::blocks::{
    BlockRefusal, BlockReply, BlockRequest, BlockSessionInfo, MAX_BLOCK_REPLY_BYTES,
    decode_block_reply, decode_session_info, encode_block_request,
};
use crate::elevation::recovery_ops::check_block_source;
use crate::elevation::{
    BlockServeSource, ElevatedOperation, ElevatedOutcome, ElevatedRequest, ElevatedResponse,
    MAX_RESPONSE_BYTES, PROTOCOL_VERSION, ProtocolError, decode_response, encode_request,
};
use crate::recovery::RecoveryError;

/// Block reads served by the elevated helper.
pub struct PipeBlockSource {
    /// The open helper session.
    link: Box<dyn ElevatedLink>,
    /// The sector size and size the helper reported.
    info: BlockSessionInfo,
    /// Cancels reads between frames.
    cancel: CancelToken,
    /// True once `End` was sent (or the link failed), so `Drop` sends nothing more.
    is_ended: bool,
} // End of struct PipeBlockSource.

impl std::fmt::Debug for PipeBlockSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PipeBlockSource")
            .field("info", &self.info)
            .field("is_ended", &self.is_ended)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl std::fmt::Debug for PipeBlockSource.

impl PipeBlockSource {
    /// Checks `source`, starts the helper session (one UAC prompt; callers show the operation
    /// and its reason first) and reads the session info.
    ///
    /// # Errors
    ///
    /// [`RecoveryError::Protocol`] with `Refused` for a target refused here or by the helper;
    /// [`RecoveryError::Os`] when the helper cannot start, fails to open the source or the pipe
    /// breaks; [`RecoveryError::Protocol`] for a malformed answer.
    pub fn open(
        sessions: &dyn ElevatedSessions,
        source: BlockServeSource,
        cancel: &CancelToken,
    ) -> Result<Self, RecoveryError> {
        check_block_source(&source)
            .map_err(|refusal| ProtocolError::Refused(refusal.refusal_reason()))?;

        let target: OsTarget = source_target(&source);
        let request: Vec<u8> = serve_request(source)?;
        let mut link: Box<dyn ElevatedLink> = sessions.open_session(&request, cancel)?;
        let first: Vec<u8> = link.receive(MAX_RESPONSE_BYTES)?;
        let response: ElevatedResponse = decode_response(&first)?;
        let info: BlockSessionInfo = session_info(response.outcome, &target)?;

        Ok(Self {
            link,
            info,
            cancel: cancel.clone(),
            is_ended: false,
        })
    } // End of fn open.

    /// The sector size and size the helper reported.
    #[must_use]
    pub fn info(&self) -> BlockSessionInfo {
        self.info
    } // End of fn info.

    /// Ends the session: the helper closes the source and exits.
    ///
    /// # Errors
    ///
    /// [`RecoveryError::Os`] when the `End` frame cannot be sent.
    pub fn end(mut self) -> Result<(), RecoveryError> {
        self.send_end().map_err(RecoveryError::from)
    } // End of fn end.

    /// Sends `End` once.
    fn send_end(&mut self) -> Result<(), OsError> {
        let is_open = !self.is_ended;

        self.is_ended = true;

        if is_open {
            let frame: Vec<u8> = encode_block_request(&BlockRequest::End);

            self.link.send(&frame)
        } else {
            Ok(())
        } // End of if is_open.
    } // End of fn send_end.

    /// One request and reply over the link.
    fn exchange(&mut self, offset: u64, length: u32) -> Result<BlockReply, BlockError> {
        let request: Vec<u8> = encode_block_request(&BlockRequest::Read { offset, length });
        let expected: usize = usize::try_from(length).unwrap_or(usize::MAX);

        self.link
            .send(&request)
            .map_err(|error| self.link_failed(&error))?;

        let frame: Vec<u8> = self
            .link
            .receive(MAX_BLOCK_REPLY_BYTES)
            .map_err(|error| self.link_failed(&error))?;

        decode_block_reply(&frame, expected).map_err(|_| BlockError::Device { os_code: None })
    } // End of fn exchange.

    /// A broken link ends the session (nothing more can be sent on it).
    fn link_failed(&mut self, error: &OsError) -> BlockError {
        self.is_ended = true;
        BlockError::Device {
            os_code: error.code(),
        }
    } // End of fn link_failed.
} // End of impl PipeBlockSource.

impl BlockSource for PipeBlockSource {
    fn sector_size(&self) -> u32 {
        self.info.sector_size
    } // End of fn sector_size.

    fn total_bytes(&self) -> u64 {
        self.info.total_bytes
    } // End of fn total_bytes.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
        let is_cancelled = self.cancel.is_cancelled();
        let is_empty = buffer.is_empty();

        if is_cancelled {
            return Err(BlockError::Cancelled);
        } // End of if is_cancelled.

        if is_empty {
            return Ok(());
        } // End of if is_empty.

        let length: u32 = check_range(offset, buffer.len(), self.info)?;
        let is_ended = self.is_ended;

        if is_ended {
            return Err(BlockError::Device { os_code: None });
        } // End of if is_ended.

        let reply: BlockReply = self.exchange(offset, length)?;

        fill_from_reply(reply, offset, buffer, self.info)
    } // End of fn read_at.
} // End of impl BlockSource for PipeBlockSource.

impl Drop for PipeBlockSource {
    fn drop(&mut self) {
        // Drop cannot report an error; when `End` cannot be sent the pipe closes with the
        // link, and the helper stops on the broken pipe instead.
        drop(self.send_end());
    } // End of fn drop.
} // End of impl Drop for PipeBlockSource.

/// The encoded `ServeBlockReads` request.
fn serve_request(source: BlockServeSource) -> Result<Vec<u8>, RecoveryError> {
    let request = ElevatedRequest {
        schema_version: PROTOCOL_VERSION,
        operation: ElevatedOperation::ServeBlockReads { source },
    };

    encode_request(&request).map_err(RecoveryError::from)
} // End of fn serve_request.

/// The error target of a block source.
fn source_target(source: &BlockServeSource) -> OsTarget {
    match source {
        BlockServeSource::Volume { volume } => OsTarget::Volume(volume.to_string_lossy()),
        BlockServeSource::VirtualDisk { path } => OsTarget::Path(path.clone()),
    } // End of match source.
} // End of fn source_target.

/// The session info of a `Done` first response; a refusal or failure becomes the error.
fn session_info(
    outcome: ElevatedOutcome,
    target: &OsTarget,
) -> Result<BlockSessionInfo, RecoveryError> {
    match outcome {
        ElevatedOutcome::Done { stdout, .. } => {
            decode_session_info(&stdout).map_err(RecoveryError::from)
        }
        ElevatedOutcome::Refused { reason } => Err(ProtocolError::Refused(reason).into()),
        ElevatedOutcome::Failed { os_code } => Err(open_failure(target, os_code).into()),
    } // End of match outcome.
} // End of fn session_info.

/// The helper could not open the source.
fn open_failure(target: &OsTarget, os_code: Option<i32>) -> OsError {
    let error = OsError::new(
        OsOperation::ReadRawVolume,
        target.clone(),
        OsErrorKind::Other,
    );

    match os_code {
        Some(code) => error.with_code(code),
        None => error,
    } // End of match os_code.
} // End of fn open_failure.

/// Refuses what the helper would refuse, before a round trip; the length as a frame field.
fn check_range(offset: u64, length: usize, info: BlockSessionInfo) -> Result<u32, BlockError> {
    let length_bytes: u64 = u64::try_from(length).unwrap_or(u64::MAX);
    let sector: u64 = u64::from(info.sector_size.max(1));
    let is_too_large = length > MAX_BLOCK_READ_BYTES;
    let is_misaligned = !offset.is_multiple_of(sector) || !length_bytes.is_multiple_of(sector);
    let end: Option<u64> = offset.checked_add(length_bytes);
    let is_out_of_range = end.is_none_or(|last| last > info.total_bytes);

    if is_too_large {
        Err(BlockError::TooLarge {
            length: length_bytes,
        })
    } else if is_misaligned {
        Err(BlockError::Misaligned {
            offset,
            length: length_bytes,
            sector_size: info.sector_size,
        })
    } else if is_out_of_range {
        Err(out_of_range(offset, length_bytes, info))
    } else {
        u32::try_from(length).map_err(|_| BlockError::TooLarge {
            length: length_bytes,
        })
    } // End of if is_too_large.
} // End of fn check_range.

/// Copies a `Data` reply into `buffer`; any other reply becomes its block error.
fn fill_from_reply(
    reply: BlockReply,
    offset: u64,
    buffer: &mut [u8],
    info: BlockSessionInfo,
) -> Result<(), BlockError> {
    let length: u64 = u64::try_from(buffer.len()).unwrap_or(u64::MAX);

    match reply {
        BlockReply::Data(bytes) => {
            buffer.copy_from_slice(&bytes);
            Ok(())
        }
        BlockReply::Failed { os_code } => Err(BlockError::Device { os_code }),
        BlockReply::Refused(BlockRefusal::OutOfRange) => Err(out_of_range(offset, length, info)),
        BlockReply::Refused(BlockRefusal::Misaligned) => Err(BlockError::Misaligned {
            offset,
            length,
            sector_size: info.sector_size,
        }),
        BlockReply::Refused(BlockRefusal::TooLarge) => Err(BlockError::TooLarge { length }),
    } // End of match reply.
} // End of fn fill_from_reply.

/// An out-of-range error for this session.
fn out_of_range(offset: u64, length: u64, info: BlockSessionInfo) -> BlockError {
    BlockError::OutOfRange {
        offset,
        length,
        total: info.total_bytes,
    }
} // End of fn out_of_range.

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use candor_os::{MemorySource, WideText};

    use crate::elevation::blocks::{decode_block_request, encode_block_reply, encode_session_info};
    use crate::elevation::{RefusalReason, encode_response};

    const GUID_PATH: &str = r"\\?\Volume{0a1b2c3d-4e5f-6789-abcd-ef0123456789}\";
    const SECTOR: u32 = 512;

    /// What the fake helper saw.
    #[derive(Debug, Default)]
    struct Seen {
        requests: Vec<Vec<u8>>,
        reads: usize,
        ended: bool,
    }

    /// A helper side that serves a `MemorySource` with the real frames.
    struct FakeLink {
        source: MemorySource,
        pending: VecDeque<Vec<u8>>,
        seen: Arc<Mutex<Seen>>,
    }

    impl ElevatedLink for FakeLink {
        fn send(&mut self, frame: &[u8]) -> Result<(), OsError> {
            let request = decode_block_request(frame).unwrap();
            let mut seen = self.seen.lock().unwrap();

            match request {
                BlockRequest::End => seen.ended = true,
                BlockRequest::Read { offset, length } => {
                    seen.reads += 1;
                    let mut bytes = vec![0_u8; length as usize];
                    let reply = match self.source.read_at(offset, &mut bytes) {
                        Ok(()) => BlockReply::Data(bytes),
                        Err(_) => BlockReply::Refused(BlockRefusal::OutOfRange),
                    };
                    self.pending.push_back(encode_block_reply(&reply));
                }
            }
            Ok(())
        }

        fn receive(&mut self, limit: usize) -> Result<Vec<u8>, OsError> {
            let frame = self.pending.pop_front().ok_or_else(|| {
                OsError::new(OsOperation::PipeIo, OsTarget::System, OsErrorKind::Other)
                    .with_code(109)
            })?;
            assert!(frame.len() <= limit);
            Ok(frame)
        }
    }

    /// Sessions that answer with `first` and then serve `image`.
    struct FakeSessions {
        first: ElevatedOutcome,
        image: Vec<u8>,
        seen: Arc<Mutex<Seen>>,
    }

    impl ElevatedSessions for FakeSessions {
        fn open_session(
            &self,
            request: &[u8],
            _cancel: &CancelToken,
        ) -> Result<Box<dyn ElevatedLink>, OsError> {
            self.seen.lock().unwrap().requests.push(request.to_vec());
            let response = ElevatedResponse {
                schema_version: PROTOCOL_VERSION,
                outcome: self.first.clone(),
            };
            Ok(Box::new(FakeLink {
                source: MemorySource::new(self.image.clone()),
                pending: VecDeque::from([encode_response(&response).unwrap()]),
                seen: Arc::clone(&self.seen),
            }))
        }
    }

    fn image() -> Vec<u8> {
        (0..8 * SECTOR).map(|index| (index % 251) as u8).collect()
    }

    fn sessions(first: ElevatedOutcome) -> FakeSessions {
        FakeSessions {
            first,
            image: image(),
            seen: Arc::default(),
        }
    }

    fn done() -> ElevatedOutcome {
        ElevatedOutcome::Done {
            exit_code: None,
            stdout: encode_session_info(&BlockSessionInfo {
                sector_size: SECTOR,
                total_bytes: u64::from(8 * SECTOR),
            }),
        }
    }

    fn volume() -> BlockServeSource {
        BlockServeSource::Volume {
            volume: WideText::from_str_units(GUID_PATH),
        }
    }

    #[test]
    fn reads_over_the_link_are_byte_exact_and_drop_sends_end() {
        let fake = sessions(done());
        let mut source = PipeBlockSource::open(&fake, volume(), &CancelToken::new()).unwrap();
        let mut buffer = vec![0_u8; 2 * SECTOR as usize];

        assert_eq!(source.sector_size(), SECTOR);
        assert_eq!(source.total_bytes(), u64::from(8 * SECTOR));
        source.read_at(u64::from(SECTOR), &mut buffer).unwrap();
        assert_eq!(buffer, image()[512..1536]);
        drop(source);

        let seen = fake.seen.lock().unwrap();
        let request = crate::elevation::decode_request(&seen.requests[0]).unwrap();
        assert_eq!(
            request.operation,
            ElevatedOperation::ServeBlockReads { source: volume() }
        );
        assert_eq!(seen.reads, 1);
        assert!(seen.ended);
    }

    #[test]
    fn misaligned_and_out_of_range_reads_are_refused_without_a_round_trip() {
        let fake = sessions(done());
        let mut source = PipeBlockSource::open(&fake, volume(), &CancelToken::new()).unwrap();
        let mut short = vec![0_u8; 100];
        let mut sector = vec![0_u8; SECTOR as usize];

        assert!(matches!(
            source.read_at(0, &mut short),
            Err(BlockError::Misaligned { .. })
        ));
        assert!(matches!(
            source.read_at(u64::from(8 * SECTOR), &mut sector),
            Err(BlockError::OutOfRange { .. })
        ));
        assert!(matches!(
            source.read_at(u64::MAX - 511, &mut sector),
            Err(BlockError::OutOfRange { .. })
        ));
        assert_eq!(fake.seen.lock().unwrap().reads, 0);
    }

    #[test]
    fn a_cancelled_token_stops_reads() {
        let fake = sessions(done());
        let cancel = CancelToken::new();
        let mut source = PipeBlockSource::open(&fake, volume(), &cancel).unwrap();
        let mut sector = vec![0_u8; SECTOR as usize];

        cancel.cancel();
        assert!(matches!(
            source.read_at(0, &mut sector),
            Err(BlockError::Cancelled)
        ));
        assert_eq!(fake.seen.lock().unwrap().reads, 0);
    }

    #[test]
    fn a_bad_target_is_refused_before_any_session_starts() {
        let fake = sessions(done());
        let bad = BlockServeSource::Volume {
            volume: WideText::from_str_units(r"\\.\C:"),
        };
        let refused = PipeBlockSource::open(&fake, bad, &CancelToken::new());

        assert!(matches!(
            refused,
            Err(RecoveryError::Protocol(ProtocolError::Refused(
                RefusalReason::OutOfRange
            )))
        ));
        assert!(fake.seen.lock().unwrap().requests.is_empty());
    }

    #[test]
    fn helper_refusals_and_failures_are_typed() {
        let refused = sessions(ElevatedOutcome::Refused {
            reason: RefusalReason::OutOfRange,
        });
        let failed = sessions(ElevatedOutcome::Failed { os_code: Some(5) });

        assert!(matches!(
            PipeBlockSource::open(&refused, volume(), &CancelToken::new()),
            Err(RecoveryError::Protocol(ProtocolError::Refused(_)))
        ));
        let Err(RecoveryError::Os(error)) =
            PipeBlockSource::open(&failed, volume(), &CancelToken::new())
        else {
            panic!("expected an OS error");
        };
        assert_eq!(error.code(), Some(5));
        assert_eq!(error.operation(), OsOperation::ReadRawVolume);
    }

    #[test]
    fn a_broken_link_ends_the_session() {
        let fake = sessions(done());
        let mut source = PipeBlockSource::open(&fake, volume(), &CancelToken::new()).unwrap();
        let mut sector = vec![0_u8; SECTOR as usize];

        // Break the link: the fake's pending queue is empty, so a receive without a send fails.
        let receive_failed = source.link.receive(16).is_err();
        assert!(receive_failed);
        source.is_ended = true;
        assert!(matches!(
            source.read_at(0, &mut sector),
            Err(BlockError::Device { .. })
        ));
    }
}
