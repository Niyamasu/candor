//! Reads `$MFT` of one volume read-only and streams metadata frames (part A.4.5, A10).
//!
//! Flow: the volume GUID path is validated, the volume is opened read-only through
//! `candor_os_windows::raw_volume::open_volume`, the boot sector and `$MFT`'s own record give
//! the MFT's data runs, the first response is `Done` with the session info, then every FILE
//! record is parsed (`candor_fs_parsers::ntfs`) and sent as metadata entries in size-capped
//! batches, followed by the end frame. Only metadata leaves the helper: a small file's data
//! that sits inside its record is never copied into a frame. A failed chunk read skips its
//! records (counted in the summary); the stream stops as soon as Candor closes the pipe, and
//! a watcher ends it after [`crate::watch::IDLE_LIMIT`] without a frame sent (a reader that
//! stays connected but stops reading).

use candor_core::elevation::mft_frames::{
    MftBatcher, MftEntry, MftEntryFlags, MftFrame, MftReference, MftSessionInfo, MftSummary,
    encode_mft_frame, encode_mft_session_info,
};
use candor_core::elevation::recovery_ops::is_volume_guid_path;
use candor_core::elevation::{
    ElevatedOutcome, ElevatedResponse, PROTOCOL_VERSION, ProtocolError, RefusalReason,
};
use candor_fs_parsers::FormatError;
use candor_fs_parsers::block::{BlockError, BlockSource, MAX_BLOCK_READ_BYTES, read_vec};
use candor_fs_parsers::ntfs::boot::{BOOT_SECTOR_BYTES, NtfsBoot, parse_boot_sector};
use candor_fs_parsers::ntfs::record::{
    NtfsData, NtfsFileName, NtfsRecord, has_file_signature, parse_file_record,
};
use candor_fs_parsers::ntfs::runlist::DataRun;
use candor_os::{CancelToken, WideText};
use candor_os_windows::pipe::PipeClient;

use crate::HelperExit;
use crate::watch::{IDLE_LIMIT, SessionWatch, run_watched};

/// The `$FILE_NAME` namespace of DOS 8.3 short names (an alias, not a hard link).
const DOS_NAMESPACE: u8 = 2;

/// The record of `$MFT` itself.
const MFT_RECORD: u64 = 0;

/// Why streaming stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MftServeError {
    /// A read of the boot sector or of `$MFT`'s own record failed.
    #[error("reading the volume failed")]
    Block(#[from] BlockError),
    /// The volume is not NTFS, or `$MFT`'s own record is damaged.
    #[error("the volume is not a readable NTFS volume")]
    Format(#[from] FormatError),
    /// `$MFT`'s data runs are not in its base record (an attribute list), so they cannot be
    /// mapped here.
    #[error("the runs of $MFT are not in its base record")]
    MftRunsUnavailable,
    /// A frame could not be encoded.
    #[error("a frame could not be encoded")]
    Protocol(#[from] ProtocolError),
    /// Candor closed its end of the pipe, or the session was cancelled (gone or idle).
    #[error("the pipe was closed")]
    Closed,
} // End of enum MftServeError.

/// Where frames go (the pipe in production, a buffer in tests).
pub trait FrameSink {
    /// Sends one frame.
    ///
    /// # Errors
    ///
    /// [`MftServeError::Closed`] once the reader is gone.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), MftServeError>;
} // End of trait FrameSink.

/// Sends frames on the helper's pipe; each sent frame counts as session activity.
struct PipeSink<'a> {
    /// The connected pipe.
    client: &'a PipeClient,
    /// The session's watch.
    watch: &'a SessionWatch,
} // End of struct PipeSink.

impl FrameSink for PipeSink<'_> {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), MftServeError> {
        let sent: Result<(), MftServeError> =
            self.client.send(frame).map_err(|_| MftServeError::Closed);

        self.watch.touch();
        sent
    } // End of fn send_frame.
} // End of impl FrameSink for PipeSink.

/// Where `$MFT` lives on the volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftLayout {
    /// The boot sector fields.
    pub boot: NtfsBoot,
    /// `$MFT`'s own data runs.
    pub runs: Vec<DataRun>,
    /// FILE records in `$MFT` (its data length divided by the record size).
    pub record_count: u64,
} // End of struct MftLayout.

/// Opens `volume` read-only and streams its MFT metadata.
#[must_use]
pub fn serve(client: &PipeClient, volume: &WideText) -> HelperExit {
    let is_valid = is_volume_guid_path(volume);

    if !is_valid {
        return crate::streams::refuse(client, RefusalReason::OutOfRange);
    } // End of if not is_valid.

    match candor_os_windows::raw_volume::open_volume(volume) {
        Ok(mut source) => serve_source(client, &mut source),
        Err(error) => send_failure(client, error.code()),
    } // End of match open_volume.
} // End of fn serve.

/// Serves an open source: the session info, then the frames.
fn serve_source(client: &PipeClient, source: &mut dyn BlockSource) -> HelperExit {
    let layout: MftLayout = match read_layout(source) {
        Ok(layout) => layout,
        Err(error) => return send_failure(client, os_code(&error)),
    }; // End of match read_layout.
    let info: MftSessionInfo = session_info(&layout);
    let answer: ElevatedResponse = response(ElevatedOutcome::Done {
        exit_code: None,
        stdout: encode_mft_session_info(&info),
    });
    let answered: HelperExit = crate::streams::send_response(client, &answer);
    let is_answered = answered == HelperExit::Answered;

    if !is_answered {
        return answered;
    } // End of if not is_answered.

    let streamed: Result<MftSummary, MftServeError> = run_watched(client, IDLE_LIMIT, |watch| {
        let mut sink = PipeSink { client, watch };

        stream_records(source, &layout, &mut sink, watch.cancel_token())
    }); // End of closure watched stream.

    match streamed {
        Ok(_summary) => HelperExit::Answered,
        Err(_stopped) => HelperExit::Failed,
    } // End of match streamed.
} // End of fn serve_source.

/// Sends a `Failed` response.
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

/// The OS code of a failure, when the device gave one.
fn os_code(error: &MftServeError) -> Option<i32> {
    match error {
        MftServeError::Block(BlockError::Device { os_code }) => *os_code,
        _ => None,
    } // End of match error.
} // End of fn os_code.

/// Reads the boot sector and `$MFT`'s own record.
///
/// # Errors
///
/// [`MftServeError::Block`], [`MftServeError::Format`] or
/// [`MftServeError::MftRunsUnavailable`].
pub fn read_layout(source: &mut dyn BlockSource) -> Result<MftLayout, MftServeError> {
    let boot_bytes: Vec<u8> = read_vec(source, 0, BOOT_SECTOR_BYTES as u64, BOOT_SECTOR_BYTES)?;
    let boot: NtfsBoot = parse_boot_sector(&boot_bytes)?;
    let mft_offset: u64 = boot
        .mft_lcn
        .checked_mul(u64::from(boot.cluster_bytes))
        .ok_or(MftServeError::MftRunsUnavailable)?;
    let record_bytes: u64 = u64::from(boot.record_bytes);
    let first: Vec<u8> = read_vec(source, mft_offset, record_bytes, MAX_BLOCK_READ_BYTES)?;
    let mft: NtfsRecord = parse_file_record(&first, MFT_RECORD)?;
    let NtfsData::NonResident { runs, size, .. } = mft.data else {
        return Err(MftServeError::MftRunsUnavailable);
    }; // End of let-else runs.
    let record_count: u64 = size / record_bytes.max(1);

    Ok(MftLayout {
        boot,
        runs,
        record_count,
    })
} // End of fn read_layout.

/// The session info of a layout.
#[must_use]
pub fn session_info(layout: &MftLayout) -> MftSessionInfo {
    MftSessionInfo {
        volume_serial: layout.boot.serial,
        cluster_bytes: layout.boot.cluster_bytes,
        record_bytes: layout.boot.record_bytes,
        record_count: layout.record_count,
    }
} // End of fn session_info.

/// Reads every FILE record of `layout` and sends batches, then the end frame.
///
/// # Errors
///
/// [`MftServeError::Closed`] when the sink is gone or `cancel` fires,
/// [`MftServeError::Protocol`] when a frame cannot be encoded.
pub fn stream_records(
    source: &mut dyn BlockSource,
    layout: &MftLayout,
    sink: &mut dyn FrameSink,
    cancel: &CancelToken,
) -> Result<MftSummary, MftServeError> {
    let mut stream = RecordStream::new(layout, cancel);

    for run in &layout.runs {
        stream.read_run(source, run, sink)?;
    } // End of for run.

    stream.finish(sink)
} // End of fn stream_records.

/// The state of one streaming pass.
struct RecordStream<'a> {
    /// The layout read.
    layout: &'a MftLayout,
    /// The next record number.
    number: u64,
    /// The batch being filled.
    batcher: MftBatcher,
    /// Counts sent at the end.
    summary: MftSummary,
    /// Stops the pass between chunks.
    cancel: &'a CancelToken,
} // End of struct RecordStream.

impl<'a> RecordStream<'a> {
    /// A pass over `layout` from record 0, stopped by `cancel`.
    fn new(layout: &'a MftLayout, cancel: &'a CancelToken) -> Self {
        Self {
            layout,
            number: 0,
            batcher: MftBatcher::new(),
            summary: MftSummary::default(),
            cancel,
        }
    } // End of fn new.

    /// The records `run` holds, never past the record count.
    fn records_in(&self, run: &DataRun) -> u64 {
        let record_bytes: u64 = u64::from(self.layout.boot.record_bytes).max(1);
        let run_bytes: u64 = run
            .clusters
            .saturating_mul(u64::from(self.layout.boot.cluster_bytes));
        let left: u64 = self.layout.record_count.saturating_sub(self.number);

        (run_bytes / record_bytes).min(left)
    } // End of fn records_in.

    /// Reads the records of one run in chunks; a sparse run only advances the numbers.
    fn read_run(
        &mut self,
        source: &mut dyn BlockSource,
        run: &DataRun,
        sink: &mut dyn FrameSink,
    ) -> Result<(), MftServeError> {
        let records: u64 = self.records_in(run);
        let Some(lcn) = run.lcn else {
            self.number = self.number.saturating_add(records);
            return Ok(());
        }; // End of let-else lcn.
        let record_bytes: u64 = u64::from(self.layout.boot.record_bytes).max(1);
        let chunk_records: u64 = (MAX_BLOCK_READ_BYTES as u64 / record_bytes).max(1);
        let run_offset: u64 = lcn.saturating_mul(u64::from(self.layout.boot.cluster_bytes));
        let mut done: u64 = 0;

        while done < records {
            let is_cancelled = self.cancel.is_cancelled();

            if is_cancelled {
                return Err(MftServeError::Closed);
            } // End of if is_cancelled.

            let count: u64 = chunk_records.min(records - done);
            let offset: u64 = run_offset.saturating_add(done.saturating_mul(record_bytes));

            self.read_chunk(source, offset, count, sink)?;
            done = done.saturating_add(count);
        } // End of while done.

        Ok(())
    } // End of fn read_run.

    /// Reads `count` records at `offset`; a failed read skips them.
    fn read_chunk(
        &mut self,
        source: &mut dyn BlockSource,
        offset: u64,
        count: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<(), MftServeError> {
        let record_bytes: u64 = u64::from(self.layout.boot.record_bytes).max(1);
        let length: u64 = count.saturating_mul(record_bytes);

        match read_vec(source, offset, length, MAX_BLOCK_READ_BYTES) {
            Ok(bytes) => self.handle_chunk(&bytes, sink),
            Err(_unreadable) => {
                self.summary.records_read = self.summary.records_read.saturating_add(count);
                self.summary.records_skipped = self.summary.records_skipped.saturating_add(count);
                self.number = self.number.saturating_add(count);
                Ok(())
            }
        } // End of match read_vec.
    } // End of fn read_chunk.

    /// Handles each record of a chunk.
    fn handle_chunk(
        &mut self,
        bytes: &[u8],
        sink: &mut dyn FrameSink,
    ) -> Result<(), MftServeError> {
        let record_bytes: usize = usize::try_from(self.layout.boot.record_bytes)
            .unwrap_or(usize::MAX)
            .max(1);

        for record in bytes.chunks_exact(record_bytes) {
            self.handle_record(record, sink)?;
            self.number = self.number.saturating_add(1);
        } // End of for record.

        Ok(())
    } // End of fn handle_chunk.

    /// Parses one record and queues its entries; unused or unreadable records send nothing.
    fn handle_record(
        &mut self,
        bytes: &[u8],
        sink: &mut dyn FrameSink,
    ) -> Result<(), MftServeError> {
        self.summary.records_read = self.summary.records_read.saturating_add(1);

        let has_signature = has_file_signature(bytes);

        if !has_signature {
            return Ok(());
        } // End of if not has_signature.

        let Ok(record) = parse_file_record(bytes, self.number) else {
            self.summary.records_skipped = self.summary.records_skipped.saturating_add(1);
            return Ok(());
        }; // End of let-else record.
        let is_in_use = record.in_use;

        if !is_in_use {
            return Ok(());
        } // End of if not is_in_use.

        for entry in record_entries(&record, self.layout.boot.cluster_bytes) {
            self.queue(entry, sink)?;
        } // End of for entry.

        Ok(())
    } // End of fn handle_record.

    /// Adds an entry, sending the batch that filled up.
    fn queue(&mut self, entry: MftEntry, sink: &mut dyn FrameSink) -> Result<(), MftServeError> {
        let full: Option<MftFrame> = self.batcher.push(entry)?;

        if let Some(frame) = full {
            send(&frame, sink)?;
        } // End of if let frame.

        Ok(())
    } // End of fn queue.

    /// Sends the last batch and the end frame.
    fn finish(mut self, sink: &mut dyn FrameSink) -> Result<MftSummary, MftServeError> {
        if let Some(frame) = self.batcher.take() {
            send(&frame, sink)?;
        } // End of if let frame.

        let end = MftFrame::End(self.summary);

        send(&end, sink)?;
        Ok(self.summary)
    } // End of fn finish.
} // End of impl RecordStream.

/// Encodes and sends one frame.
fn send(frame: &MftFrame, sink: &mut dyn FrameSink) -> Result<(), MftServeError> {
    let bytes: Vec<u8> = encode_mft_frame(frame)?;

    sink.send_frame(&bytes)
} // End of fn send.

/// The metadata entries of one in-use record (never its data bytes).
///
/// A base record gives one entry per hard-link name (DOS short names dropped when a long
/// name exists), each with the record's sizes, or one sizes-only entry when its names are
/// elsewhere. An extension record gives its names with zero sizes and, when it holds the
/// unnamed data stream, one sizes-only entry.
#[must_use]
pub fn record_entries(record: &NtfsRecord, cluster_bytes: u32) -> Vec<MftEntry> {
    let is_extension = record.base.is_some();
    let (logical_size, allocated_size): (u64, u64) = data_sizes(&record.data, cluster_bytes);
    let template: MftEntry = entry_template(record, logical_size, allocated_size);
    let names: Vec<&NtfsFileName> = link_names(&record.names);
    let has_data = !matches!(record.data, NtfsData::Missing);
    let needs_sizes_entry = if is_extension {
        has_data
    } else {
        names.is_empty()
    };
    let name_sizes: (u64, u64) = if is_extension {
        (0, 0)
    } else {
        (logical_size, allocated_size)
    };
    let mut entries: Vec<MftEntry> = Vec::with_capacity(names.len().saturating_add(1));

    for name in names {
        entries.push(named_entry(&template, name, name_sizes));
    } // End of for name.

    if needs_sizes_entry {
        entries.push(template);
    } // End of if needs_sizes_entry.

    entries
} // End of fn record_entries.

/// The fields every entry of a record shares (empty name, no parent).
fn entry_template(record: &NtfsRecord, logical_size: u64, allocated_size: u64) -> MftEntry {
    let owner: MftReference = record.base.map_or(
        MftReference {
            record: record.number,
            sequence: record.sequence,
        },
        |base| MftReference {
            record: base.record,
            sequence: base.sequence,
        },
    );
    let directory_bit: u8 = if record.is_directory {
        MftEntryFlags::DIRECTORY
    } else {
        0
    };
    let extension_bit: u8 = if record.base.is_some() {
        MftEntryFlags::EXTENSION
    } else {
        0
    };
    let flags: MftEntryFlags =
        MftEntryFlags::from_bits(directory_bit | extension_bit).unwrap_or_default();
    let times = record.standard_times.unwrap_or_default();

    MftEntry {
        record: owner,
        parent: MftReference::default(),
        name: Vec::new(),
        flags,
        logical_size,
        allocated_size,
        attributes: record.file_attributes,
        created: times.created,
        modified: times.modified,
        accessed: times.accessed,
    }
} // End of fn entry_template.

/// The template with one name and its parent.
fn named_entry(template: &MftEntry, name: &NtfsFileName, sizes: (u64, u64)) -> MftEntry {
    let (logical_size, allocated_size) = sizes;

    MftEntry {
        parent: MftReference {
            record: name.parent.record,
            sequence: name.parent.sequence,
        },
        name: name.name.clone(),
        logical_size,
        allocated_size,
        ..template.clone()
    }
} // End of fn named_entry.

/// The names that are hard links: every name but DOS short names, unless only those exist.
fn link_names(names: &[NtfsFileName]) -> Vec<&NtfsFileName> {
    let long_names: Vec<&NtfsFileName> = names
        .iter()
        .filter(|name| name.namespace != DOS_NAMESPACE)
        .collect();
    let has_long_names = !long_names.is_empty();

    if has_long_names {
        long_names
    } else {
        names.iter().collect()
    } // End of if has_long_names.
} // End of fn link_names.

/// The logical and allocated sizes of the unnamed data stream (resident data takes no
/// clusters; sparse runs take none).
fn data_sizes(data: &NtfsData, cluster_bytes: u32) -> (u64, u64) {
    match data {
        NtfsData::Missing => (0, 0),
        NtfsData::Resident(bytes) => (u64::try_from(bytes.len()).unwrap_or(u64::MAX), 0),
        NtfsData::NonResident { runs, size, .. } => {
            let clusters: u64 = runs
                .iter()
                .filter(|run| run.lcn.is_some())
                .fold(0, |total, run| total.saturating_add(run.clusters));

            (*size, clusters.saturating_mul(u64::from(cluster_bytes)))
        }
    } // End of match data.
} // End of fn data_sizes.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_core::elevation::mft_frames::decode_mft_frame;
    use candor_fs_parsers::block::MemorySource;
    use candor_fs_parsers::ntfs::boot::encode_boot_sector;
    use candor_fs_parsers::ntfs::record::{FileReference, NtfsTimes, encode_file_record};

    const CLUSTER: u32 = 4096;
    const RECORD: u32 = 1024;
    const MFT_LCN: u64 = 4;
    const MFT_RECORDS: u64 = 40;
    const SECRET: &[u8] = b"resident secret bytes";

    #[derive(Default)]
    struct VecSink {
        frames: Vec<Vec<u8>>,
        close_after: Option<usize>,
    }

    impl FrameSink for VecSink {
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), MftServeError> {
            if self.close_after == Some(self.frames.len()) {
                return Err(MftServeError::Closed);
            }
            self.frames.push(frame.to_vec());
            Ok(())
        }
    }

    fn reference(record: u64) -> FileReference {
        FileReference {
            record,
            sequence: 1,
        }
    }

    fn name(parent: u64, text: &str, namespace: u8) -> NtfsFileName {
        NtfsFileName {
            parent: reference(parent),
            name: text.encode_utf16().collect(),
            namespace,
            times: NtfsTimes::default(),
        }
    }

    fn record(number: u64, names: Vec<NtfsFileName>, data: NtfsData, dir: bool) -> NtfsRecord {
        NtfsRecord {
            number,
            sequence: 1,
            in_use: true,
            is_directory: dir,
            base: None,
            standard_times: Some(NtfsTimes {
                created: 1,
                modified: 2,
                mft_changed: 3,
                accessed: 4,
            }),
            file_attributes: 0x20,
            names,
            data,
            other_runs: Vec::new(),
        }
    }

    fn non_resident(lcn: u64, clusters: u64, size: u64) -> NtfsData {
        NtfsData::NonResident {
            runs: vec![DataRun {
                lcn: Some(lcn),
                clusters,
            }],
            size,
            compressed: false,
            encrypted: false,
        }
    }

    /// A small NTFS image: root, a folder, a resident file, a non-resident file, a hard
    /// link with a DOS alias, a deleted record and a damaged record.
    fn image() -> Vec<u8> {
        let boot = NtfsBoot {
            bytes_per_sector: 512,
            cluster_bytes: CLUSTER,
            total_sectors: 256,
            mft_lcn: MFT_LCN,
            mft_mirror_lcn: 20,
            record_bytes: RECORD,
            serial: 0xABCD,
        };
        let mut bytes = vec![0u8; 256 * 512];
        let mut records: Vec<NtfsRecord> = vec![
            record(
                0,
                vec![name(5, "$MFT", 3)],
                non_resident(MFT_LCN, 10, MFT_RECORDS * u64::from(RECORD)),
                false,
            ),
            record(5, vec![name(5, ".", 3)], NtfsData::Missing, true),
            record(24, vec![name(5, "docs", 1)], NtfsData::Missing, true),
            record(
                25,
                vec![name(24, "a.txt", 1)],
                NtfsData::Resident(SECRET.to_vec()),
                false,
            ),
            record(
                26,
                vec![name(5, "big.bin", 1)],
                non_resident(30, 2, 6000),
                false,
            ),
            record(
                27,
                vec![
                    name(5, "linked-long-name.txt", 1),
                    name(5, "LINKED~1.TXT", 2),
                    name(24, "second.txt", 0),
                ],
                NtfsData::Resident(vec![1, 2, 3]),
                false,
            ),
        ];
        let mut deleted = record(28, vec![name(5, "gone.txt", 1)], NtfsData::Missing, false);

        deleted.in_use = false;
        records.push(deleted);
        bytes[..512].copy_from_slice(&encode_boot_sector(&boot).unwrap());

        for one in &records {
            let encoded = encode_file_record(one, RECORD).unwrap();
            let at = (MFT_LCN * u64::from(CLUSTER) + one.number * u64::from(RECORD)) as usize;

            bytes[at..at + RECORD as usize].copy_from_slice(&encoded);
        }

        let damaged_at = (MFT_LCN * u64::from(CLUSTER) + 29 * u64::from(RECORD)) as usize;

        bytes[damaged_at..damaged_at + 4].copy_from_slice(b"FILE");
        bytes[damaged_at + 4] = 0xFF;
        bytes
    }

    fn entries_of(frames: &[Vec<u8>]) -> (Vec<MftEntry>, Option<MftSummary>) {
        let mut entries = Vec::new();
        let mut end = None;

        for frame in frames {
            match decode_mft_frame(frame).unwrap() {
                MftFrame::Batch(batch) => entries.extend(batch),
                MftFrame::End(summary) => end = Some(summary),
            }
        }
        (entries, end)
    }

    fn text(entry: &MftEntry) -> String {
        String::from_utf16(&entry.name).unwrap()
    }

    #[test]
    fn streams_metadata_of_in_use_records_only() {
        let mut source = MemorySource::new(image());
        let layout = read_layout(&mut source).unwrap();
        let mut sink = VecSink::default();
        let summary = stream_records(&mut source, &layout, &mut sink, &CancelToken::new()).unwrap();
        let (entries, end) = entries_of(&sink.frames);
        let names: Vec<String> = entries.iter().map(text).collect();

        assert_eq!(layout.record_count, MFT_RECORDS);
        assert_eq!(session_info(&layout).volume_serial, 0xABCD);
        assert_eq!(end, Some(summary));
        assert_eq!(summary.records_read, MFT_RECORDS);
        assert_eq!(summary.records_skipped, 1);
        assert!(names.contains(&"a.txt".to_owned()));
        assert!(names.contains(&"second.txt".to_owned()));
        assert!(!names.contains(&"gone.txt".to_owned()));
        assert!(!names.contains(&"LINKED~1.TXT".to_owned()));

        let big = entries
            .iter()
            .find(|entry| text(entry) == "big.bin")
            .unwrap();

        assert_eq!(big.logical_size, 6000);
        assert_eq!(big.allocated_size, 2 * u64::from(CLUSTER));
        assert_eq!(big.parent.record, 5);
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.record.record == 27)
                .count(),
            2
        );
    }

    #[test]
    fn resident_content_never_leaves_the_helper() {
        let mut source = MemorySource::new(image());
        let layout = read_layout(&mut source).unwrap();
        let mut sink = VecSink::default();

        stream_records(&mut source, &layout, &mut sink, &CancelToken::new()).unwrap();

        for frame in &sink.frames {
            let leaks = frame.windows(SECRET.len()).any(|window| window == SECRET);

            assert!(!leaks, "a frame carried file content");
        }
    }

    #[test]
    fn a_closed_pipe_stops_the_stream() {
        let mut source = MemorySource::new(image());
        let layout = read_layout(&mut source).unwrap();
        let mut sink = VecSink {
            close_after: Some(0),
            ..VecSink::default()
        };

        assert!(matches!(
            stream_records(&mut source, &layout, &mut sink, &CancelToken::new()),
            Err(MftServeError::Closed)
        ));
        assert!(sink.frames.is_empty());
    }

    #[test]
    fn a_cancelled_session_stops_before_reading_records() {
        let mut source = MemorySource::new(image());
        let layout = read_layout(&mut source).unwrap();
        let mut sink = VecSink::default();
        let cancel = CancelToken::new();

        cancel.cancel();

        assert!(matches!(
            stream_records(&mut source, &layout, &mut sink, &cancel),
            Err(MftServeError::Closed)
        ));
        assert!(sink.frames.is_empty());
    }

    #[test]
    fn a_volume_that_is_not_ntfs_is_refused() {
        let mut source = MemorySource::new(vec![0u8; 64 * 1024]);

        assert!(matches!(
            read_layout(&mut source),
            Err(MftServeError::Format(_))
        ));
    }

    #[test]
    fn only_volume_guid_paths_are_accepted() {
        let good = r"\\?\Volume{0a1b2c3d-0000-1111-2222-333344445555}";
        let accepted = [good.to_owned(), format!("{good}\\")];
        let refused = [
            r"C:\",
            r"\\.\C:",
            r"\\host\C$",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{0a1b2c3d-0000-1111-2222-33334444555}",
            r"\\?\Volume{0a1b2c3d-0000-1111-2222-33334444555x}",
            r"\\?\Volume{0a1b2c3d-0000-1111-2222-333344445555}\Windows",
            "",
        ];

        for path in &accepted {
            assert!(
                is_volume_guid_path(&WideText::from(path.as_str())),
                "{path}"
            );
        }
        for path in refused {
            assert!(!is_volume_guid_path(&WideText::from(path)), "{path}");
        }
    }

    #[test]
    fn extension_records_carry_sizes_for_their_base() {
        let mut extension = record(
            30,
            vec![name(5, "extra", 1)],
            non_resident(40, 3, 9000),
            false,
        );

        extension.base = Some(reference(26));

        let entries = record_entries(&extension, CLUSTER);

        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| entry.record.record == 26));
        assert!(
            entries
                .iter()
                .all(|entry| entry.flags.contains(MftEntryFlags::EXTENSION))
        );
        assert_eq!(entries[0].allocated_size, 0);
        assert_eq!(entries[1].allocated_size, 3 * u64::from(CLUSTER));
        assert!(entries[1].name.is_empty());
    }

    /// Counts frames and entries without keeping them.
    #[derive(Default)]
    struct CountingSink {
        entries: u64,
        end: Option<MftSummary>,
    }

    impl FrameSink for CountingSink {
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), MftServeError> {
            match decode_mft_frame(frame).unwrap() {
                MftFrame::Batch(batch) => self.entries += u64::try_from(batch.len()).unwrap(),
                MftFrame::End(summary) => self.end = Some(summary),
            }
            Ok(())
        }
    }

    /// Streams a real NTFS volume named by `CANDOR_VM_MFT_VOLUME` (a `\\?\Volume{GUID}\`
    /// path) read-only. Needs administrator rights, so it runs only in the elevated VM job.
    #[test]
    #[ignore = "admin-only: runs in the elevated VM job"]
    fn streams_a_real_ntfs_volume_on_an_elevated_vm() {
        let volume = std::env::var("CANDOR_VM_MFT_VOLUME").expect("CANDOR_VM_MFT_VOLUME");
        let volume = WideText::from_str_units(&volume);
        assert!(is_volume_guid_path(&volume));

        let mut source = candor_os_windows::raw_volume::open_volume(&volume).unwrap();
        let layout = read_layout(&mut source).unwrap();
        let mut sink = CountingSink::default();
        let started = std::time::Instant::now();
        let summary = stream_records(&mut source, &layout, &mut sink, &CancelToken::new()).unwrap();
        let seconds = started.elapsed().as_secs_f64();

        assert!(sink.entries > 0);
        assert_eq!(sink.end, Some(summary));
        println!(
            "MFT stream: {} records read, {} skipped, {} entries in {seconds:.2} s",
            summary.records_read, summary.records_skipped, sink.entries
        );
    }
}
