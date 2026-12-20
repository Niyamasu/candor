//! NTFS data runs (the mapping pairs of a non-resident attribute): Candor's own decoder and
//! encoder.
//!
//! Each run starts with a header byte: the low nibble is the size of the length field, the high
//! nibble the size of the offset field (0 marks a sparse run). The length is a positive signed
//! little-endian integer; the offset is a signed little-endian delta from the previous run's
//! first cluster. A header byte of 0 ends the list (the end of the input ends it too).

use crate::format_error::FormatError;

/// The format name used in errors.
const FORMAT: &str = "ntfs runlist";

/// The widest length or offset field (eight bytes).
const MAX_FIELD_BYTES: usize = 8;

/// One run: `clusters` clusters starting at `lcn`, or a sparse run (`lcn` is `None`, read as
/// zeroes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataRun {
    /// The first logical cluster, `None` for a sparse run.
    pub lcn: Option<u64>,
    /// The run length in clusters.
    pub clusters: u64,
} // End of struct DataRun.

/// Decodes a runlist (relative, signed LCN offsets) into absolute runs.
///
/// # Errors
///
/// [`FormatError`] when a header or field runs past `bytes`, a run has zero or negative length,
/// an LCN leaves the `u64` range, or the total cluster count overflows.
pub fn decode_runlist(bytes: &[u8]) -> Result<Vec<DataRun>, FormatError> {
    let mut runs: Vec<DataRun> = Vec::new();
    let mut position: usize = 0;
    let mut previous_lcn: u64 = 0;
    let mut total_clusters: u64 = 0;

    while let Some(&header) = bytes.get(position) {
        let is_end = header == 0;

        if is_end {
            break;
        } // End of if is_end.

        let (run, next_position, lcn): (DataRun, usize, u64) =
            decode_one(bytes, position, header, previous_lcn)?;

        total_clusters = total_clusters
            .checked_add(run.clusters)
            .ok_or_else(|| invalid("total clusters"))?;
        previous_lcn = lcn;
        position = next_position;
        runs.push(run);
    } // End of while let header.

    Ok(runs)
} // End of fn decode_runlist.

/// Decodes the run whose header byte sits at `position`; returns the run, the position after it
/// and the LCN the next offset is relative to.
fn decode_one(
    bytes: &[u8],
    position: usize,
    header: u8,
    previous_lcn: u64,
) -> Result<(DataRun, usize, u64), FormatError> {
    let length_size: usize = usize::from(header & 0x0F);
    let offset_size: usize = usize::from(header >> 4);
    let has_valid_sizes =
        (1..=MAX_FIELD_BYTES).contains(&length_size) && offset_size <= MAX_FIELD_BYTES;

    if !has_valid_sizes {
        return Err(invalid("run header"));
    } // End of if not has_valid_sizes.

    let length_start: usize = position
        .checked_add(1)
        .ok_or_else(|| invalid("run header"))?;
    let offset_start: usize = length_start + length_size;
    let end: usize = offset_start + offset_size;
    let length_field: &[u8] = field_slice(bytes, length_start, offset_start)?;
    let offset_field: &[u8] = field_slice(bytes, offset_start, end)?;
    let clusters: u64 = decode_length(length_field)?;
    let is_sparse = offset_field.is_empty();
    let (lcn, next_base): (Option<u64>, u64) = if is_sparse {
        (None, previous_lcn)
    } else {
        let delta: i64 = sign_extend(offset_field);
        let lcn: u64 = previous_lcn
            .checked_add_signed(delta)
            .ok_or_else(|| invalid("run offset"))?;

        (Some(lcn), lcn)
    }; // End of if is_sparse.
    let run = DataRun { lcn, clusters };

    Ok((run, end, next_base))
} // End of fn decode_one.

/// The bytes `start..end`, or [`FormatError::Truncated`].
fn field_slice(bytes: &[u8], start: usize, end: usize) -> Result<&[u8], FormatError> {
    bytes.get(start..end).ok_or(FormatError::Truncated {
        format: FORMAT,
        needed: end,
        available: bytes.len(),
    })
} // End of fn field_slice.

/// A run length: a positive signed integer (zero and negative lengths are refused).
fn decode_length(field: &[u8]) -> Result<u64, FormatError> {
    let value: i64 = sign_extend(field);
    let is_positive = value > 0;

    if is_positive {
        u64::try_from(value).map_err(|_| invalid("run length"))
    } else {
        Err(invalid("run length"))
    } // End of if is_positive.
} // End of fn decode_length.

/// The little-endian two's-complement integer of 1 to 8 bytes in `field`.
fn sign_extend(field: &[u8]) -> i64 {
    let is_negative = field.last().is_some_and(|byte| byte & 0x80 != 0);
    let fill: u8 = if is_negative { 0xFF } else { 0x00 };
    let mut raw: [u8; MAX_FIELD_BYTES] = [fill; MAX_FIELD_BYTES];

    for (slot, byte) in raw.iter_mut().zip(field) {
        *slot = *byte;
    } // End of for slot.

    i64::from_le_bytes(raw)
} // End of fn sign_extend.

/// Encodes absolute runs as a runlist (the inverse of [`decode_runlist`]), ending with the 0
/// terminator.
///
/// # Errors
///
/// [`FormatError`] when a run has zero clusters, a length does not fit a positive `i64`, or an
/// offset does not fit eight bytes.
pub fn encode_runlist(runs: &[DataRun]) -> Result<Vec<u8>, FormatError> {
    let mut bytes: Vec<u8> =
        Vec::with_capacity(runs.len().saturating_mul(1 + 2 * MAX_FIELD_BYTES) + 1);
    let mut previous_lcn: u64 = 0;

    for run in runs {
        let length: i64 = i64::try_from(run.clusters).map_err(|_| invalid("run length"))?;
        let is_empty = length == 0;

        if is_empty {
            return Err(invalid("run length"));
        } // End of if is_empty.

        let length_field: Vec<u8> = minimal_signed(length);
        let offset_field: Vec<u8> = encode_offset(run.lcn, previous_lcn)?;
        let header: u8 = field_header(length_field.len(), offset_field.len())?;

        bytes.push(header);
        bytes.extend_from_slice(&length_field);
        bytes.extend_from_slice(&offset_field);
        previous_lcn = run.lcn.unwrap_or(previous_lcn);
    } // End of for run.

    bytes.push(0);

    Ok(bytes)
} // End of fn encode_runlist.

/// The offset field of a run starting at `lcn` (empty for a sparse run).
fn encode_offset(lcn: Option<u64>, previous_lcn: u64) -> Result<Vec<u8>, FormatError> {
    let Some(lcn) = lcn else {
        return Ok(Vec::new());
    }; // End of let-else lcn.

    let delta: i128 = i128::from(lcn) - i128::from(previous_lcn);
    let delta: i64 = i64::try_from(delta).map_err(|_| invalid("run offset"))?;

    Ok(minimal_signed(delta))
} // End of fn encode_offset.

/// The header byte for fields of `length_size` and `offset_size` bytes.
fn field_header(length_size: usize, offset_size: usize) -> Result<u8, FormatError> {
    let length_nibble: u8 = u8::try_from(length_size).map_err(|_| invalid("run header"))?;
    let offset_nibble: u8 = u8::try_from(offset_size).map_err(|_| invalid("run header"))?;

    Ok((offset_nibble << 4) | length_nibble)
} // End of fn field_header.

/// The shortest little-endian two's-complement bytes of `value` (at least one byte).
fn minimal_signed(value: i64) -> Vec<u8> {
    let full: [u8; MAX_FIELD_BYTES] = value.to_le_bytes();
    let mut size: usize = MAX_FIELD_BYTES;

    while size > 1 && is_redundant_top(&full, size) {
        size -= 1;
    } // End of while size.

    full.get(..size).map(<[u8]>::to_vec).unwrap_or_default()
} // End of fn minimal_signed.

/// True when the top byte of the first `size` bytes only repeats the sign of the byte below.
fn is_redundant_top(full: &[u8; MAX_FIELD_BYTES], size: usize) -> bool {
    let top: Option<u8> = full.get(size - 1).copied();
    let below: Option<u8> = full.get(size - 2).copied();

    match (top, below) {
        (Some(0x00), Some(below)) => below & 0x80 == 0,
        (Some(0xFF), Some(below)) => below & 0x80 != 0,
        _ => false,
    } // End of match top.
} // End of fn is_redundant_top.

/// An [`FormatError::Invalid`] of this format.
fn invalid(field: &'static str) -> FormatError {
    FormatError::Invalid {
        format: FORMAT,
        field,
    }
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn run(lcn: Option<u64>, clusters: u64) -> DataRun {
        DataRun { lcn, clusters }
    }

    #[test]
    fn decodes_absolute_runs_from_relative_offsets() {
        // 0x21: 1-byte length 0x18, 2-byte offset 0x5634; then 0x11: length 0x10, offset -0x10.
        let bytes: [u8; 8] = [0x21, 0x18, 0x34, 0x56, 0x11, 0x10, 0xF0, 0x00];

        assert_eq!(
            decode_runlist(&bytes).unwrap(),
            vec![run(Some(0x5634), 0x18), run(Some(0x5624), 0x10)]
        );
    } // End of fn decodes_absolute_runs_from_relative_offsets.

    #[test]
    fn negative_offsets_move_backwards() {
        let runs: Vec<DataRun> = vec![run(Some(1000), 3), run(Some(10), 2), run(Some(5000), 1)];
        let bytes: Vec<u8> = encode_runlist(&runs).unwrap();

        assert_eq!(decode_runlist(&bytes).unwrap(), runs);
        // An offset that goes below cluster 0 is refused.
        assert_eq!(
            decode_runlist(&[0x11, 0x01, 0x05, 0x11, 0x01, 0xF0, 0x00]),
            Err(invalid("run offset"))
        );
    } // End of fn negative_offsets_move_backwards.

    #[test]
    fn sparse_runs_have_no_lcn_and_keep_the_base() {
        // 0x01: sparse run of 4 clusters between two real runs; the third offset is relative
        // to the first run, not to the sparse one.
        let bytes: [u8; 8] = [0x11, 0x02, 0x20, 0x01, 0x04, 0x11, 0x01, 0x10];

        assert_eq!(
            decode_runlist(&bytes).unwrap(),
            vec![run(Some(0x20), 2), run(None, 4), run(Some(0x30), 1)]
        );
        assert_eq!(
            encode_runlist(&[run(Some(0x20), 2), run(None, 4), run(Some(0x30), 1)]).unwrap(),
            [bytes.as_slice(), &[0x00]].concat()
        );
    } // End of fn sparse_runs_have_no_lcn_and_keep_the_base.

    #[test]
    fn zero_length_runs_are_refused() {
        assert_eq!(
            decode_runlist(&[0x11, 0x00, 0x05]),
            Err(invalid("run length"))
        );
        assert_eq!(decode_runlist(&[0x10, 0x05]), Err(invalid("run header")));
        assert_eq!(
            encode_runlist(&[run(Some(5), 0)]),
            Err(invalid("run length"))
        );
    } // End of fn zero_length_runs_are_refused.

    #[test]
    fn negative_lengths_truncation_and_overflow_are_refused() {
        // A length of 0xFF is -1.
        assert_eq!(
            decode_runlist(&[0x11, 0xFF, 0x05]),
            Err(invalid("run length"))
        );
        assert!(matches!(
            decode_runlist(&[0x31, 0x05, 0x01]),
            Err(FormatError::Truncated { .. })
        ));
        assert_eq!(decode_runlist(&[0x19, 0x01]), Err(invalid("run header")));
        assert_eq!(
            encode_runlist(&[run(Some(1), u64::MAX)]),
            Err(invalid("run length"))
        );

        // Two runs of i64::MAX clusters and one more overflow the total.
        let huge: Vec<DataRun> = vec![
            run(None, i64::MAX as u64),
            run(None, i64::MAX as u64),
            run(None, 2),
        ];
        let bytes: Vec<u8> = encode_runlist(&huge).unwrap();

        assert_eq!(decode_runlist(&bytes), Err(invalid("total clusters")));
    } // End of fn negative_lengths_truncation_and_overflow_are_refused.

    #[test]
    fn a_zero_delta_still_takes_one_offset_byte() {
        let runs: Vec<DataRun> = vec![run(Some(7), 1), run(Some(7), 1)];
        let bytes: Vec<u8> = encode_runlist(&runs).unwrap();

        assert_eq!(bytes, vec![0x11, 0x01, 0x07, 0x11, 0x01, 0x00, 0x00]);
        assert_eq!(decode_runlist(&bytes).unwrap(), runs);
        assert_eq!(minimal_signed(0x80), vec![0x80, 0x00]);
        assert_eq!(minimal_signed(-0x80), vec![0x80]);
        assert_eq!(minimal_signed(-0x81), vec![0x7F, 0xFF]);
    } // End of fn a_zero_delta_still_takes_one_offset_byte.

    fn run_strategy() -> impl Strategy<Value = DataRun> {
        (
            proptest::option::of(0_u64..(1_u64 << 48)),
            1_u64..=(i64::MAX as u64),
        )
            .prop_map(|(lcn, clusters)| DataRun { lcn, clusters })
    }

    proptest! {
        #[test]
        fn encode_then_decode_gives_the_same_runs(
            runs in proptest::collection::vec(run_strategy(), 0..24),
        ) {
            let total: Option<u64> = runs
                .iter()
                .try_fold(0_u64, |sum, run| sum.checked_add(run.clusters));
            let bytes: Vec<u8> = encode_runlist(&runs).unwrap();
            let decoded = decode_runlist(&bytes);

            match total {
                Some(_) => prop_assert_eq!(decoded.unwrap(), runs),
                None => prop_assert_eq!(decoded, Err(invalid("total clusters"))),
            }
        }

        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = decode_runlist(&data);
        }
    }
} // End of mod tests.
