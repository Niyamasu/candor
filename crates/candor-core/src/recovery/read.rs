//! Reading a candidate's content from its pieces, in bounded chunks.

use candor_os::{BlockError, BlockSource, CancelToken, read_unaligned};

use crate::recovery::error::{RecoveryError, RecoveryStep};
use crate::recovery::model::DataPiece;

/// The chunk size handed to a sink.
pub const READ_CHUNK_BYTES: u64 = 1024 * 1024;

/// Streams the first `size` bytes of the concatenated `pieces` to `sink`; returns the bytes
/// streamed (less than `size` when the pieces are shorter).
///
/// # Errors
///
/// [`RecoveryError::Block`] from a read, [`RecoveryError::Cancelled`], or the sink's error.
pub fn stream_pieces(
    source: &mut dyn BlockSource,
    pieces: &[DataPiece],
    size: u64,
    cancel: &CancelToken,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), RecoveryError>,
) -> Result<u64, RecoveryError> {
    let mut remaining: u64 = size;
    let mut buffer: Vec<u8> = Vec::new();

    for piece in pieces {
        let (offset, length): (Option<u64>, u64) = match piece {
            DataPiece::Stored { extent } => (Some(extent.offset), extent.length),
            DataPiece::Zeroes { length } => (None, *length),
        }; // End of match piece.
        let mut done: u64 = 0;
        let wanted: u64 = length.min(remaining);

        while done < wanted {
            if cancel.is_cancelled() {
                return Err(RecoveryError::Cancelled);
            } // End of if is_cancelled.

            let chunk: u64 = (wanted - done).min(READ_CHUNK_BYTES);
            let chunk_size: usize = usize::try_from(chunk).map_err(|_| RecoveryError::Cancelled)?;

            buffer.clear();
            buffer.resize(chunk_size, 0);
            read_piece(source, offset, done, &mut buffer)?;
            sink(&buffer)?;
            done += chunk;
        } // End of while done.

        remaining -= wanted;
    } // End of for piece.

    Ok(size - remaining)
} // End of fn stream_pieces.

/// Fills `buffer` from a stored piece at `offset + done`; a sparse piece stays zero.
fn read_piece(
    source: &mut dyn BlockSource,
    offset: Option<u64>,
    done: u64,
    buffer: &mut [u8],
) -> Result<(), RecoveryError> {
    let Some(start) = offset else {
        return Ok(());
    }; // End of let-else start.
    let position: u64 = start.saturating_add(done);

    read_unaligned(source, position, buffer).map_err(content_read_error)
} // End of fn read_piece.

/// A content read failure; a cancelled read stays [`RecoveryError::Cancelled`].
fn content_read_error(error: BlockError) -> RecoveryError {
    match error {
        BlockError::Cancelled => RecoveryError::Cancelled,
        other => RecoveryError::Block {
            step: RecoveryStep::ReadContent,
            source: other,
        },
    } // End of match error.
} // End of fn content_read_error.

/// The first `min(size, limit)` bytes of the concatenated `pieces`.
///
/// # Errors
///
/// As [`stream_pieces`].
pub fn read_prefix(
    source: &mut dyn BlockSource,
    pieces: &[DataPiece],
    size: u64,
    limit: u64,
    cancel: &CancelToken,
) -> Result<Vec<u8>, RecoveryError> {
    let wanted: u64 = size.min(limit);
    let mut bytes: Vec<u8> = Vec::new();

    stream_pieces(source, pieces, wanted, cancel, &mut |chunk: &[u8]| {
        bytes.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(bytes)
} // End of fn read_prefix.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{ByteExtent, MemorySource};

    #[test]
    fn pieces_concatenate_with_sparse_zeroes_and_stop_at_size() {
        let mut source = MemorySource::new((0_u8..100).collect());
        let pieces = [
            DataPiece::Stored {
                extent: ByteExtent::new(10, 3),
            },
            DataPiece::Zeroes { length: 2 },
            DataPiece::Stored {
                extent: ByteExtent::new(50, 10),
            },
        ];
        let bytes = read_prefix(&mut source, &pieces, 7, u64::MAX, &CancelToken::new()).unwrap();

        assert_eq!(bytes, vec![10, 11, 12, 0, 0, 50, 51]);
    }

    #[test]
    fn a_cancelled_read_stops() {
        let mut source = MemorySource::new(vec![1; 10]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let pieces = [DataPiece::Stored {
            extent: ByteExtent::new(0, 10),
        }];

        assert!(matches!(
            read_prefix(&mut source, &pieces, 10, 10, &cancel),
            Err(RecoveryError::Cancelled)
        ));
    }

    /// A source whose reads report a cancelled helper session.
    struct CancelledSource;

    impl BlockSource for CancelledSource {
        fn sector_size(&self) -> u32 {
            1
        }

        fn total_bytes(&self) -> u64 {
            100
        }

        fn read_at(&mut self, _offset: u64, _buffer: &mut [u8]) -> Result<(), BlockError> {
            Err(BlockError::Cancelled)
        }
    }

    #[test]
    fn a_read_cancelled_by_the_source_is_reported_as_cancelled() {
        let pieces = [DataPiece::Stored {
            extent: ByteExtent::new(0, 10),
        }];

        assert!(matches!(
            read_prefix(&mut CancelledSource, &pieces, 10, 10, &CancelToken::new()),
            Err(RecoveryError::Cancelled)
        ));
    }

    #[test]
    fn a_device_read_failure_stays_a_block_error() {
        let pieces = [DataPiece::Stored {
            extent: ByteExtent::new(200, 10),
        }];
        let mut source = MemorySource::new(vec![1; 10]);

        assert!(matches!(
            read_prefix(&mut source, &pieces, 10, 10, &CancelToken::new()),
            Err(RecoveryError::Block { .. })
        ));
    }

    #[test]
    fn pieces_shorter_than_the_size_report_the_short_count() {
        let mut source = MemorySource::new(vec![7; 10]);
        let pieces = [DataPiece::Stored {
            extent: ByteExtent::new(0, 4),
        }];
        let streamed = stream_pieces(&mut source, &pieces, 10, &CancelToken::new(), &mut |_| {
            Ok(())
        })
        .unwrap();

        assert_eq!(streamed, 4);
    }
}
