//! The read-only block source every recovery parser and scanner reads through.
//!
//! [`BlockSource`] has read methods only: no implementation can write, so a scan can never
//! change the disk or image it reads (part H.2.5, "Never write"). A live volume needs
//! sector-aligned offsets and lengths; [`read_unaligned`] turns any byte range into the aligned
//! reads that cover it, so parsers never deal with alignment.

/// The largest single read a caller may ask for (4 MiB); larger ranges are read in pieces.
pub const MAX_BLOCK_READ_BYTES: usize = 4 * 1024 * 1024;

/// Why a block read failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlockError {
    /// The range ends past the end of the source.
    #[error("read of {length} bytes at offset {offset} ends past the source size {total}")]
    OutOfRange {
        /// The first byte asked for.
        offset: u64,
        /// The bytes asked for.
        length: u64,
        /// The source size in bytes.
        total: u64,
    },
    /// The source needs sector-aligned reads and the range is not aligned.
    #[error("read of {length} bytes at offset {offset} is not aligned to {sector_size} bytes")]
    Misaligned {
        /// The first byte asked for.
        offset: u64,
        /// The bytes asked for.
        length: u64,
        /// The sector size the source needs.
        sector_size: u32,
    },
    /// One read asked for more than [`MAX_BLOCK_READ_BYTES`].
    #[error("read of {length} bytes exceeds the per-read limit")]
    TooLarge {
        /// The bytes asked for.
        length: u64,
    },
    /// The device, the image file or the helper's pipe failed.
    #[error("the device read failed (os code {os_code:?})")]
    Device {
        /// The OS error code, when there is one.
        os_code: Option<i32>,
    },
    /// The caller cancelled the read.
    #[error("the read was cancelled")]
    Cancelled,
} // End of enum BlockError.

/// A read-only source of bytes: a disk image, a live volume, or blocks served by the elevated
/// helper over its pipe.
///
/// Contract: implementations never open their device for writing; `read_at` fills the whole
/// buffer or fails; sources with `sector_size() > 1` refuse unaligned ranges with
/// [`BlockError::Misaligned`] (use [`read_unaligned`]).
pub trait BlockSource: Send {
    /// The alignment unit in bytes (1 for an in-memory image, 512 or 4096 for a volume).
    fn sector_size(&self) -> u32;

    /// The source size in bytes.
    fn total_bytes(&self) -> u64;

    /// Fills `buffer` with the bytes at `offset`.
    ///
    /// # Errors
    ///
    /// [`BlockError::OutOfRange`] past the end, [`BlockError::Misaligned`] for an unaligned
    /// range on an aligned source, [`BlockError::TooLarge`] past [`MAX_BLOCK_READ_BYTES`],
    /// [`BlockError::Device`] when the device fails, [`BlockError::Cancelled`].
    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError>;
} // End of trait BlockSource.

/// An image held in memory (tests, fuzzing, synthetic images); any alignment is accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemorySource {
    /// The image bytes.
    bytes: Vec<u8>,
} // End of struct MemorySource.

impl MemorySource {
    /// Wraps `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    } // End of fn new.

    /// The image bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    } // End of fn bytes.

    /// Gives the image bytes back.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    } // End of fn into_bytes.
} // End of impl MemorySource.

impl BlockSource for MemorySource {
    fn sector_size(&self) -> u32 {
        1
    } // End of fn sector_size.

    fn total_bytes(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    } // End of fn total_bytes.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
        let range: std::ops::Range<usize> =
            checked_range(offset, buffer.len(), self.total_bytes())?;
        let Some(source) = self.bytes.get(range) else {
            return Err(out_of_range(offset, buffer.len(), self.total_bytes()));
        }; // End of let-else source.

        buffer.copy_from_slice(source);
        Ok(())
    } // End of fn read_at.
} // End of impl BlockSource for MemorySource.

/// Reads `buffer.len()` bytes at any `offset`, issuing the sector-aligned reads that cover the
/// range (at most [`MAX_BLOCK_READ_BYTES`] each) and copying the wanted part out.
///
/// # Errors
///
/// The first [`BlockError`] of an underlying read, or [`BlockError::OutOfRange`].
pub fn read_unaligned(
    source: &mut dyn BlockSource,
    offset: u64,
    buffer: &mut [u8],
) -> Result<(), BlockError> {
    let total: u64 = source.total_bytes();

    checked_range(offset, buffer.len(), total)?;

    let sector: u64 = u64::from(source.sector_size().max(1));
    let mut done: usize = 0;

    while done < buffer.len() {
        let position: u64 = offset.saturating_add(as_u64(done));
        let aligned_start: u64 = position - position % sector;
        let skip: usize = usize::try_from(position - aligned_start).unwrap_or(0);
        let wanted: usize = buffer.len() - done;
        let span: u64 = round_up(as_u64(skip.saturating_add(wanted)), sector);
        let capped_span: u64 = span.min(round_down(as_u64(MAX_BLOCK_READ_BYTES), sector));
        let readable: u64 = round_down(total.saturating_sub(aligned_start), sector);
        let read_length: u64 = capped_span.min(readable);
        let mut chunk: Vec<u8> = vec![0; usize::try_from(read_length).unwrap_or(0)];

        source.read_at(aligned_start, &mut chunk)?;

        let useful: usize = chunk.len().saturating_sub(skip).min(wanted);
        let is_stuck = useful == 0;

        if is_stuck {
            return Err(out_of_range(offset, buffer.len(), total));
        } // End of if is_stuck.

        let (Some(target), Some(piece)) = (
            buffer.get_mut(done..done + useful),
            chunk.get(skip..skip + useful),
        ) else {
            return Err(out_of_range(offset, buffer.len(), total));
        }; // End of let-else target.

        target.copy_from_slice(piece);
        done += useful;
    } // End of while done.

    Ok(())
} // End of fn read_unaligned.

/// Reads `length` bytes at `offset` into a new vector, refusing more than `limit` bytes.
///
/// # Errors
///
/// [`BlockError::TooLarge`] when `length > limit`, otherwise as [`read_unaligned`].
pub fn read_vec(
    source: &mut dyn BlockSource,
    offset: u64,
    length: u64,
    limit: usize,
) -> Result<Vec<u8>, BlockError> {
    let is_over_limit = length > as_u64(limit);

    if is_over_limit {
        return Err(BlockError::TooLarge { length });
    } // End of if is_over_limit.

    let size: usize = usize::try_from(length).map_err(|_| BlockError::TooLarge { length })?;
    let mut buffer: Vec<u8> = vec![0; size];

    read_unaligned(source, offset, &mut buffer)?;
    Ok(buffer)
} // End of fn read_vec.

/// The in-bounds index range of a read, or [`BlockError::OutOfRange`].
fn checked_range(
    offset: u64,
    length: usize,
    total: u64,
) -> Result<std::ops::Range<usize>, BlockError> {
    let end: Option<u64> = offset.checked_add(as_u64(length));
    let is_inside = end.is_some_and(|end| end <= total);

    if !is_inside {
        return Err(out_of_range(offset, length, total));
    } // End of if not is_inside.

    let start: usize = usize::try_from(offset).map_err(|_| out_of_range(offset, length, total))?;
    let stop: usize = start
        .checked_add(length)
        .ok_or_else(|| out_of_range(offset, length, total))?;

    Ok(start..stop)
} // End of fn checked_range.

/// The out-of-range error for a read.
fn out_of_range(offset: u64, length: usize, total: u64) -> BlockError {
    BlockError::OutOfRange {
        offset,
        length: as_u64(length),
        total,
    }
} // End of fn out_of_range.

/// `value` widened to `u64` (saturating on a hypothetical 128-bit `usize`).
fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn as_u64.

/// `value` rounded up to a multiple of `unit` (saturating).
fn round_up(value: u64, unit: u64) -> u64 {
    let remainder: u64 = value % unit;
    let is_aligned = remainder == 0;

    if is_aligned {
        value
    } else {
        value.saturating_add(unit - remainder)
    } // End of if is_aligned.
} // End of fn round_up.

/// `value` rounded down to a multiple of `unit`.
fn round_down(value: u64, unit: u64) -> u64 {
    value - value % unit
} // End of fn round_down.

#[cfg(test)]
mod tests {
    use super::*;

    /// A source that refuses unaligned reads, like a live volume.
    struct AlignedOnly {
        inner: MemorySource,
        sector: u32,
        reads: Vec<(u64, usize)>,
    }

    impl BlockSource for AlignedOnly {
        fn sector_size(&self) -> u32 {
            self.sector
        }

        fn total_bytes(&self) -> u64 {
            self.inner.total_bytes()
        }

        fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
            let sector = u64::from(self.sector);
            if !offset.is_multiple_of(sector) || !(buffer.len() as u64).is_multiple_of(sector) {
                return Err(BlockError::Misaligned {
                    offset,
                    length: buffer.len() as u64,
                    sector_size: self.sector,
                });
            }
            self.reads.push((offset, buffer.len()));
            self.inner.read_at(offset, buffer)
        }
    }

    fn image(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    #[test]
    fn memory_source_reads_and_refuses_past_the_end() {
        let mut source = MemorySource::new(image(100));
        let mut buffer = [0_u8; 10];

        source.read_at(90, &mut buffer).unwrap();
        assert_eq!(buffer[0], 90);
        assert!(matches!(
            source.read_at(95, &mut buffer),
            Err(BlockError::OutOfRange { .. })
        ));
        assert!(matches!(
            source.read_at(u64::MAX, &mut buffer),
            Err(BlockError::OutOfRange { .. })
        ));
    }

    #[test]
    fn unaligned_reads_become_aligned_reads_with_the_same_bytes() {
        let bytes = image(4096);
        let mut source = AlignedOnly {
            inner: MemorySource::new(bytes.clone()),
            sector: 512,
            reads: Vec::new(),
        };
        let mut buffer = vec![0_u8; 700];

        read_unaligned(&mut source, 300, &mut buffer).unwrap();
        assert_eq!(buffer, bytes[300..1000]);
        assert!(
            source
                .reads
                .iter()
                .all(|(offset, len)| offset % 512 == 0 && len % 512 == 0)
        );
    }

    #[test]
    fn read_vec_refuses_more_than_the_limit() {
        let mut source = MemorySource::new(image(64));

        assert!(matches!(
            read_vec(&mut source, 0, 65, 64),
            Err(BlockError::TooLarge { .. })
        ));
        assert_eq!(read_vec(&mut source, 4, 4, 64).unwrap(), vec![4, 5, 6, 7]);
    }
}
