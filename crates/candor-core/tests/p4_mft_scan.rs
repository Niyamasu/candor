//! Phase 4, A10: the fast MFT scan builds the walker's tree from metadata frames.
//!
//! The elevated helper is replaced by a fake `ElevatedSessions` whose link replays prepared
//! frames; the walker runs over `FakeFileSystem`. No test touches a real volume or elevates.
#![cfg(feature = "mft")]
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use candor_core::elevation::mft_frames::{
    MftBatcher, MftEntry, MftEntryFlags, MftFrame, MftReference, MftSessionInfo, MftSummary,
    encode_mft_frame, encode_mft_session_info,
};
use candor_core::elevation::{
    ElevatedOperation, ElevatedOutcome, ElevatedResponse, PROTOCOL_VERSION, ProtocolError,
    RefusalReason, decode_request, encode_response,
};
use candor_core::error::CoreError;
use candor_core::storage::RunControl;
use candor_core::storage::aggregate::{SizeAccount, size_account};
use candor_core::storage::mft::{FastScanNotice, FastScanOutcome, fast_scan, ids};
use candor_core::storage::scan::{ScanOptions, ScanStatus, scan};
use candor_os::recovery::{ElevatedLink, ElevatedSessions};
use candor_os::{CancelToken, NullProgress, OsError, OsErrorKind, OsOperation, OsTarget, WideText};
use candor_testkit::fakes::FakeFileSystem;

const SERIAL: u64 = 0x5EED;
const VOLUME: &str = r"\\?\Volume{00000000-0000-0000-0000-000000000001}\";
const DIR: u8 = MftEntryFlags::DIRECTORY;

/// A link that replays frames and records what was sent.
struct ReplayLink {
    frames: VecDeque<Vec<u8>>,
} // End of struct ReplayLink.

impl ElevatedLink for ReplayLink {
    fn send(&mut self, _frame: &[u8]) -> Result<(), OsError> {
        Ok(())
    } // End of fn send.

    fn receive(&mut self, limit: usize) -> Result<Vec<u8>, OsError> {
        let frame = self.frames.pop_front().ok_or_else(|| {
            OsError::new(OsOperation::PipeIo, OsTarget::System, OsErrorKind::Other)
        })?;

        assert!(frame.len() <= limit, "frame over the receive limit");
        Ok(frame)
    } // End of fn receive.
} // End of impl ElevatedLink for ReplayLink.

/// Sessions that hand out one replay link and keep the request.
struct ReplaySessions {
    frames: Mutex<Option<Vec<Vec<u8>>>>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
} // End of struct ReplaySessions.

impl ReplaySessions {
    fn new(frames: Vec<Vec<u8>>) -> Self {
        Self {
            frames: Mutex::new(Some(frames)),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    } // End of fn new.
} // End of impl ReplaySessions.

impl ElevatedSessions for ReplaySessions {
    fn open_session(
        &self,
        request: &[u8],
        _cancel: &CancelToken,
    ) -> Result<Box<dyn ElevatedLink>, OsError> {
        self.requests.lock().unwrap().push(request.to_vec());

        let frames = self.frames.lock().unwrap().take().ok_or_else(|| {
            OsError::new(OsOperation::Elevate, OsTarget::System, OsErrorKind::Other)
        })?;

        Ok(Box::new(ReplayLink {
            frames: frames.into(),
        }))
    } // End of fn open_session.
} // End of impl ElevatedSessions for ReplaySessions.

fn done_response() -> Vec<u8> {
    let info = MftSessionInfo {
        volume_serial: SERIAL,
        cluster_bytes: 4096,
        record_bytes: 1024,
        record_count: 1000,
    };
    let response = ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome: ElevatedOutcome::Done {
            exit_code: None,
            stdout: encode_mft_session_info(&info),
        },
    };

    encode_response(&response).unwrap()
}

fn response(outcome: ElevatedOutcome) -> Vec<u8> {
    encode_response(&ElevatedResponse {
        schema_version: PROTOCOL_VERSION,
        outcome,
    })
    .unwrap()
}

fn entry(record: u64, parent: u64, name: &str, flags: u8, size: u64) -> MftEntry {
    MftEntry {
        record: MftReference {
            record,
            sequence: 1,
        },
        parent: MftReference {
            record: parent,
            sequence: 1,
        },
        name: name.encode_utf16().collect(),
        flags: MftEntryFlags::from_bits(flags).unwrap(),
        logical_size: size,
        allocated_size: size.div_ceil(4096) * 4096,
        attributes: if flags & DIR != 0 { 0x10 } else { 0x20 },
        created: 0,
        modified: 0,
        accessed: 0,
    }
}

/// The helper's frames for `entries`: session info, batches, end.
fn stream(entries: Vec<MftEntry>) -> Vec<Vec<u8>> {
    let mut frames: Vec<Vec<u8>> = vec![done_response()];
    let mut batcher = MftBatcher::new();
    let count = entries.len() as u64;

    for one in entries {
        if let Some(frame) = batcher.push(one).unwrap() {
            frames.push(encode_mft_frame(&frame).unwrap());
        }
    }
    if let Some(frame) = batcher.take() {
        frames.push(encode_mft_frame(&frame).unwrap());
    }
    frames.push(
        encode_mft_frame(&MftFrame::End(MftSummary {
            records_read: count,
            records_skipped: 0,
        }))
        .unwrap(),
    );
    frames
}

fn run(sessions: &ReplaySessions, cancel: &CancelToken) -> Result<FastScanOutcome, CoreError> {
    let notice = FastScanNotice::new(WideText::from(VOLUME));
    let choice = notice.accept();
    let control = RunControl::new(cancel, &NullProgress);

    fast_scan(sessions, &choice, OsStr::new(r"D:\"), control)
}

/// The same small volume as a fake file system and as MFT entries.
fn sample_volume() -> (FakeFileSystem, Vec<MftEntry>) {
    let root = Path::new(r"D:\");
    let fs = FakeFileSystem::new(root, SERIAL);
    let files: [(&str, usize, u64, u64); 5] = [
        (r"D:\docs\a.txt", 10, 31, 30),
        (r"D:\docs\b.bin", 5000, 32, 30),
        (r"D:\docs\deep\c.dat", 70_000, 34, 33),
        (r"D:\top.log", 4096, 35, 5),
        (r"D:\empty.txt", 0, 36, 5),
    ];
    let mut entries = vec![
        entry(5, 5, ".", DIR, 0),
        entry(0, 5, "$MFT", 0, 1 << 20),
        entry(30, 5, "docs", DIR, 0),
        entry(33, 30, "deep", DIR, 0),
        entry(37, 5, "empty-folder", DIR, 0),
    ];

    fs.add_dir(Path::new(r"D:\docs")).unwrap();
    fs.add_dir(Path::new(r"D:\docs\deep")).unwrap();
    fs.add_dir(Path::new(r"D:\empty-folder")).unwrap();

    for (path, size, record, parent) in files {
        let path = PathBuf::from(path);
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();

        fs.add_file(&path, &vec![7u8; size]).unwrap();
        entries.push(entry(record, parent, &name, 0, size as u64));
    }

    (fs, entries)
}

fn walker_account(fs: &FakeFileSystem) -> SizeAccount {
    let cancel = CancelToken::new();
    let control = RunControl::new(&cancel, &NullProgress);
    let outcome = scan(
        fs,
        &[PathBuf::from(r"D:\")],
        &ScanOptions::default(),
        control,
    )
    .unwrap();

    size_account(&outcome.tree)
}

#[test]
fn fast_scan_totals_match_the_walker() {
    let (fs, entries) = sample_volume();
    let sessions = ReplaySessions::new(stream(entries));
    let outcome = run(&sessions, &CancelToken::new()).unwrap();
    let mft = size_account(&outcome.scan.tree);
    let walked = walker_account(&fs);

    assert_eq!(outcome.scan.status, ScanStatus::Completed);
    assert_eq!(mft.logical, walked.logical);
    assert_eq!(mft.allocated, walked.allocated);
    assert_eq!(mft.files, walked.files);
    assert_eq!(mft.folders, walked.folders);
    assert_eq!(outcome.scan.tree.len(), 9);
}

#[test]
fn results_are_labelled_snapshot() {
    let (_fs, entries) = sample_volume();
    let sessions = ReplaySessions::new(stream(entries));
    let outcome = run(&sessions, &CancelToken::new()).unwrap();

    assert!(
        outcome
            .scan
            .limitations
            .iter()
            .any(|limitation| limitation.what().id() == ids::SNAPSHOT_WHAT)
    );
    assert_eq!(outcome.session.volume_serial, SERIAL);
}

#[test]
fn hard_links_are_charged_once() {
    let entries = vec![
        entry(5, 5, ".", DIR, 0),
        entry(30, 5, "a", DIR, 0),
        entry(40, 5, "one.bin", 0, 9000),
        entry(40, 30, "two.bin", 0, 9000),
    ];
    let sessions = ReplaySessions::new(stream(entries));
    let outcome = run(&sessions, &CancelToken::new()).unwrap();
    let account = size_account(&outcome.scan.tree);

    assert_eq!(account.logical, 9000);
    assert_eq!(account.files, 1);
    assert_eq!(account.shared_link_bytes, 9000);
    assert_eq!(outcome.scan.counters.hard_link_repeats, 1);
}

#[test]
fn distinct_files_of_equal_size_are_both_charged() {
    let entries = vec![
        entry(5, 5, ".", DIR, 0),
        entry(40, 5, "one.bin", 0, 9000),
        entry(41, 5, "two.bin", 0, 9000),
    ];
    let sessions = ReplaySessions::new(stream(entries));
    let account = size_account(&run(&sessions, &CancelToken::new()).unwrap().scan.tree);

    assert_eq!(account.logical, 18_000);
    assert_eq!(account.shared_link_bytes, 0);
}

#[test]
fn the_request_names_only_the_chosen_volume_and_the_notice_says_why() {
    let notice = FastScanNotice::new(WideText::from(VOLUME));

    assert_eq!(notice.operation().id(), ids::NOTICE_OPERATION);
    assert_eq!(notice.reason().id(), ids::NOTICE_REASON);

    let (_fs, entries) = sample_volume();
    let sessions = ReplaySessions::new(stream(entries));

    run(&sessions, &CancelToken::new()).unwrap();

    let requests = sessions.requests.lock().unwrap();
    let request = decode_request(&requests[0]).unwrap();

    assert_eq!(requests.len(), 1);
    assert_eq!(
        request.operation,
        ElevatedOperation::ScanMft {
            volume: WideText::from(VOLUME)
        }
    );
}

#[test]
fn a_refusal_is_a_protocol_error() {
    let sessions = ReplaySessions::new(vec![response(ElevatedOutcome::Refused {
        reason: RefusalReason::OutOfRange,
    })]);
    let error = run(&sessions, &CancelToken::new()).unwrap_err();

    assert!(matches!(
        error,
        CoreError::Elevation(ProtocolError::Refused(RefusalReason::OutOfRange))
    ));
}

#[test]
fn a_helper_failure_is_a_read_mft_error_with_its_code() {
    let sessions =
        ReplaySessions::new(vec![response(ElevatedOutcome::Failed { os_code: Some(5) })]);
    let error = run(&sessions, &CancelToken::new()).unwrap_err();

    let CoreError::Os(os) = error else {
        panic!("expected an OS error, got {error:?}");
    };
    assert_eq!(os.operation(), OsOperation::ReadMft);
    assert_eq!(os.code(), Some(5));
}

#[test]
fn a_malformed_frame_stops_the_scan() {
    let sessions = ReplaySessions::new(vec![done_response(), vec![9, 9, 9]]);
    let error = run(&sessions, &CancelToken::new()).unwrap_err();

    assert!(matches!(
        error,
        CoreError::Elevation(ProtocolError::Invalid(_))
    ));
}

#[test]
fn a_stream_cut_before_its_end_frame_fails() {
    let (_fs, entries) = sample_volume();
    let mut frames = stream(entries);

    frames.pop();

    let sessions = ReplaySessions::new(frames);

    assert!(matches!(
        run(&sessions, &CancelToken::new()),
        Err(CoreError::Os(_))
    ));
}

#[test]
fn cancelling_stops_before_reading_entries() {
    let (_fs, entries) = sample_volume();
    let sessions = ReplaySessions::new(stream(entries));
    let cancel = CancelToken::new();

    cancel.cancel();

    assert!(matches!(run(&sessions, &cancel), Err(CoreError::Cancelled)));
}
