//! Binary frames of a block-read session with the elevated helper.
//!
//! After an `ElevatedOperation::ServeBlockReads` request the helper answers once in JSON
//! (`Done` with [`BlockSessionInfo`] as its output, or `Refused`), then serves fixed-size
//! [`BlockRequest`] frames, one [`BlockReply`] each, until [`BlockRequest::End`] or until
//! Candor's end of the pipe closes. Only reads exist: the frame set has no write.

use candor_os::MAX_BLOCK_READ_BYTES;

use crate::elevation::ProtocolError;

/// The size of every request frame.
pub const BLOCK_REQUEST_BYTES: usize = 13;

/// The size of the session info.
pub const BLOCK_SESSION_INFO_BYTES: usize = 12;

/// The largest reply frame.
pub const MAX_BLOCK_REPLY_BYTES: usize = MAX_BLOCK_READ_BYTES + 8;

/// Request tag: end the session.
const TAG_END: u8 = 0;
/// Request tag and reply tag: a read / its data.
const TAG_READ: u8 = 1;
/// Reply tag: the device read failed.
const TAG_FAILED: u8 = 2;
/// Reply tag: the helper refused the read.
const TAG_REFUSED: u8 = 3;

/// The source the helper opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockSessionInfo {
    /// The sector size every read must align to.
    pub sector_size: u32,
    /// The source size in bytes.
    pub total_bytes: u64,
} // End of struct BlockSessionInfo.

/// One request frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockRequest {
    /// Read `length` bytes at `offset` (both sector-aligned, `length` at most
    /// [`MAX_BLOCK_READ_BYTES`]).
    Read {
        /// The first byte.
        offset: u64,
        /// The bytes.
        length: u32,
    },
    /// End the session; the helper closes the device and exits.
    End,
} // End of enum BlockRequest.

/// Why the helper refused a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockRefusal {
    /// Past the end of the source.
    OutOfRange,
    /// Not sector-aligned.
    Misaligned,
    /// Longer than [`MAX_BLOCK_READ_BYTES`] or zero.
    TooLarge,
} // End of enum BlockRefusal.

/// One reply frame.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlockReply {
    /// The bytes read.
    Data(Vec<u8>),
    /// The device read failed.
    Failed {
        /// The OS error code.
        os_code: Option<i32>,
    },
    /// The read was refused before touching the device.
    Refused(BlockRefusal),
} // End of enum BlockReply.

/// Encodes a request frame (always [`BLOCK_REQUEST_BYTES`] bytes).
#[must_use]
pub fn encode_block_request(request: &BlockRequest) -> Vec<u8> {
    let (tag, offset, length): (u8, u64, u32) = match request {
        BlockRequest::Read { offset, length } => (TAG_READ, *offset, *length),
        BlockRequest::End => (TAG_END, 0, 0),
    }; // End of match request.
    let mut frame: Vec<u8> = Vec::with_capacity(BLOCK_REQUEST_BYTES);

    frame.push(tag);
    frame.extend_from_slice(&offset.to_le_bytes());
    frame.extend_from_slice(&length.to_le_bytes());
    frame
} // End of fn encode_block_request.

/// Decodes a request frame.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] for a wrong size, an unknown tag or a read length of 0 or past
/// [`MAX_BLOCK_READ_BYTES`].
pub fn decode_block_request(bytes: &[u8]) -> Result<BlockRequest, ProtocolError> {
    let Some((&tag, rest)) = bytes.split_first() else {
        return Err(invalid("empty block request"));
    }; // End of let-else tag.
    let is_wrong_size = bytes.len() != BLOCK_REQUEST_BYTES;

    if is_wrong_size {
        return Err(invalid("block request has the wrong size"));
    } // End of if is_wrong_size.

    let offset: u64 = u64::from_le_bytes(array_at(rest, 0)?);
    let length: u32 = u32::from_le_bytes(array_at(rest, 8)?);
    let is_length_valid =
        length > 0 && usize::try_from(length).is_ok_and(|n| n <= MAX_BLOCK_READ_BYTES);

    match tag {
        TAG_END => Ok(BlockRequest::End),
        TAG_READ if is_length_valid => Ok(BlockRequest::Read { offset, length }),
        TAG_READ => Err(invalid("block read length is out of range")),
        _ => Err(invalid("unknown block request tag")),
    } // End of match tag.
} // End of fn decode_block_request.

/// Encodes a reply frame.
#[must_use]
pub fn encode_block_reply(reply: &BlockReply) -> Vec<u8> {
    match reply {
        BlockReply::Data(bytes) => {
            let mut frame: Vec<u8> = Vec::with_capacity(bytes.len() + 1);

            frame.push(TAG_READ);
            frame.extend_from_slice(bytes);
            frame
        }
        BlockReply::Failed { os_code } => {
            let has_code: u8 = u8::from(os_code.is_some());
            let code: i32 = os_code.unwrap_or(0);
            let mut frame: Vec<u8> = vec![TAG_FAILED, has_code];

            frame.extend_from_slice(&code.to_le_bytes());
            frame
        }
        BlockReply::Refused(refusal) => vec![TAG_REFUSED, refusal_byte(*refusal)],
    } // End of match reply.
} // End of fn encode_block_reply.

/// Decodes a reply frame to a read of `expected_length` bytes.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] for an unknown tag, a data length other than `expected_length`
/// or a malformed failure or refusal.
pub fn decode_block_reply(
    bytes: &[u8],
    expected_length: usize,
) -> Result<BlockReply, ProtocolError> {
    let Some((&tag, rest)) = bytes.split_first() else {
        return Err(invalid("empty block reply"));
    }; // End of let-else tag.

    match tag {
        TAG_READ if rest.len() == expected_length => Ok(BlockReply::Data(rest.to_vec())),
        TAG_READ => Err(invalid("block reply has the wrong length")),
        TAG_FAILED => decode_failure(rest),
        TAG_REFUSED => decode_refusal(rest),
        _ => Err(invalid("unknown block reply tag")),
    } // End of match tag.
} // End of fn decode_block_reply.

/// Encodes the session info (the `Done` output of the first response).
#[must_use]
pub fn encode_session_info(info: &BlockSessionInfo) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity(BLOCK_SESSION_INFO_BYTES);

    bytes.extend_from_slice(&info.sector_size.to_le_bytes());
    bytes.extend_from_slice(&info.total_bytes.to_le_bytes());
    bytes
} // End of fn encode_session_info.

/// Decodes the session info.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] for a wrong size or a sector size of 0.
pub fn decode_session_info(bytes: &[u8]) -> Result<BlockSessionInfo, ProtocolError> {
    let is_wrong_size = bytes.len() != BLOCK_SESSION_INFO_BYTES;

    if is_wrong_size {
        return Err(invalid("block session info has the wrong size"));
    } // End of if is_wrong_size.

    let sector_size: u32 = u32::from_le_bytes(array_at(bytes, 0)?);
    let total_bytes: u64 = u64::from_le_bytes(array_at(bytes, 4)?);
    let is_sector_valid = sector_size > 0;

    if is_sector_valid {
        Ok(BlockSessionInfo {
            sector_size,
            total_bytes,
        })
    } else {
        Err(invalid("block session sector size is 0"))
    } // End of if is_sector_valid.
} // End of fn decode_session_info.

/// Decodes the body of a failure reply.
fn decode_failure(rest: &[u8]) -> Result<BlockReply, ProtocolError> {
    let has_code: u8 = *rest.first().ok_or_else(|| invalid("short failure reply"))?;
    let tail: &[u8] = rest.get(1..).unwrap_or_default();
    let code: i32 = i32::from_le_bytes(array_at(tail, 0)?);
    let is_size_valid = rest.len() == 5;

    if !is_size_valid {
        return Err(invalid("failure reply has the wrong size"));
    } // End of if not is_size_valid.

    let os_code: Option<i32> = (has_code == 1).then_some(code);

    Ok(BlockReply::Failed { os_code })
} // End of fn decode_failure.

/// Decodes the body of a refusal reply.
fn decode_refusal(rest: &[u8]) -> Result<BlockReply, ProtocolError> {
    match rest {
        [0] => Ok(BlockReply::Refused(BlockRefusal::OutOfRange)),
        [1] => Ok(BlockReply::Refused(BlockRefusal::Misaligned)),
        [2] => Ok(BlockReply::Refused(BlockRefusal::TooLarge)),
        _ => Err(invalid("unknown block refusal")),
    } // End of match rest.
} // End of fn decode_refusal.

/// The wire byte of a refusal.
fn refusal_byte(refusal: BlockRefusal) -> u8 {
    match refusal {
        BlockRefusal::OutOfRange => 0,
        BlockRefusal::Misaligned => 1,
        BlockRefusal::TooLarge => 2,
    } // End of match refusal.
} // End of fn refusal_byte.

/// The `N` bytes of `bytes` at `at`.
fn array_at<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], ProtocolError> {
    let end: usize = at
        .checked_add(N)
        .ok_or_else(|| invalid("field offset overflows"))?;
    let slice: &[u8] = bytes
        .get(at..end)
        .ok_or_else(|| invalid("frame is too short"))?;

    <[u8; N]>::try_from(slice).map_err(|_| invalid("frame is too short"))
} // End of fn array_at.

/// An invalid-frame error.
fn invalid(what: &str) -> ProtocolError {
    ProtocolError::Invalid(what.to_owned())
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        for request in [
            BlockRequest::Read {
                offset: 4096,
                length: 512,
            },
            BlockRequest::End,
        ] {
            let frame = encode_block_request(&request);

            assert_eq!(frame.len(), BLOCK_REQUEST_BYTES);
            assert_eq!(decode_block_request(&frame).unwrap(), request);
        }
    }

    #[test]
    fn oversized_or_empty_reads_are_invalid() {
        let too_large = BlockRequest::Read {
            offset: 0,
            length: u32::MAX,
        };
        let empty = BlockRequest::Read {
            offset: 0,
            length: 0,
        };

        assert!(decode_block_request(&encode_block_request(&too_large)).is_err());
        assert!(decode_block_request(&encode_block_request(&empty)).is_err());
        assert!(decode_block_request(&[9; BLOCK_REQUEST_BYTES]).is_err());
        assert!(decode_block_request(&[1, 2]).is_err());
    }

    #[test]
    fn replies_round_trip() {
        let replies = [
            BlockReply::Data(vec![1, 2, 3]),
            BlockReply::Failed { os_code: Some(5) },
            BlockReply::Failed { os_code: None },
            BlockReply::Refused(BlockRefusal::Misaligned),
        ];

        for reply in replies {
            assert_eq!(
                decode_block_reply(&encode_block_reply(&reply), 3).unwrap(),
                reply
            );
        }
        assert!(decode_block_reply(&encode_block_reply(&BlockReply::Data(vec![1])), 2).is_err());
    }

    #[test]
    fn session_info_round_trips_and_rejects_zero_sectors() {
        let info = BlockSessionInfo {
            sector_size: 4096,
            total_bytes: 1 << 40,
        };

        assert_eq!(
            decode_session_info(&encode_session_info(&info)).unwrap(),
            info
        );
        assert!(decode_session_info(&[0; BLOCK_SESSION_INFO_BYTES]).is_err());
    }
}
