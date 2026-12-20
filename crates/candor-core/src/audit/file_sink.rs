//! The audit log on disk: one JSON line per record, one file per month
//! (`audit-YYYY-MM.jsonl`), each append flushed and synced before it returns.
//!
//! The chain continues across files: the first record of a new month carries the previous
//! file's last hash. Opening the folder recovers the head from the newest record; a torn last
//! line (a write that never returned, so no action followed it) is cut off first. Only one
//! process may append at a time (the caller holds the single-instance lock).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use candor_os::FileTime;

use super::{AuditError, AuditEvent, AuditHash, AuditReceipt, AuditRecord, AuditSink, next_link};

/// File-name prefix of an audit file.
const FILE_PREFIX: &str = "audit-";

/// File-name extension of an audit file.
const FILE_SUFFIX: &str = ".jsonl";

/// 100-ns ticks per day.
const TICKS_PER_DAY: u64 = 864_000_000_000;

/// Days from 1601-01-01 to 1970-01-01.
const DAYS_1601_TO_1970: i64 = 134_774;

/// Appends chained records to the monthly files of one folder.
#[derive(Debug)]
pub struct FileAuditSink {
    dir: PathBuf,
    head: Option<AuditReceipt>,
    newest_name: Option<String>,
    open: Option<(String, File)>,
    recovered_torn_bytes: u64,
    is_broken: bool,
} // End of struct FileAuditSink.

impl FileAuditSink {
    /// Opens (creating when missing) the audit folder `dir` and recovers the chain head.
    ///
    /// # Errors
    ///
    /// [`AuditError::Io`] when the folder or a file cannot be read, created or truncated;
    /// [`AuditError::ChainBroken`] when the newest complete record cannot be parsed (the log
    /// was edited, so nothing is appended to it).
    pub fn open(dir: &Path) -> Result<Self, AuditError> {
        std::fs::create_dir_all(dir).map_err(|source| io_error(dir, source))?;

        let names: Vec<String> = audit_file_names(dir)?;
        let mut recovered_torn_bytes: u64 = 0;
        let mut head: Option<AuditReceipt> = None;

        if let Some(newest) = names.last() {
            recovered_torn_bytes = cut_torn_tail(&dir.join(newest))?;
        } // End of if let newest.

        for name in names.iter().rev() {
            head = last_receipt(&dir.join(name))?;

            if head.is_some() {
                break;
            } // End of if head found.
        } // End of for name.

        Ok(Self {
            dir: dir.to_path_buf(),
            head,
            newest_name: names.last().cloned(),
            open: None,
            recovered_torn_bytes,
            is_broken: false,
        })
    } // End of fn open.

    /// Bytes of a torn last line cut off when the log was opened (0 when none).
    #[must_use]
    pub fn recovered_torn_bytes(&self) -> u64 {
        self.recovered_torn_bytes
    } // End of fn recovered_torn_bytes.

    /// The audit folder.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    } // End of fn dir.

    /// The file a record written at `time` goes to: its month, never older than the newest
    /// file (a clock set back keeps the files in chain order).
    fn target_name(&self, time: FileTime) -> String {
        let month_name: String = file_name_for(time);

        match &self.newest_name {
            Some(newest) if *newest > month_name => newest.clone(),
            Some(_) | None => month_name,
        } // End of match newest_name.
    } // End of fn target_name.

    /// The open append handle of `name`, opening it when needed.
    fn file_for(&mut self, name: &str) -> Result<&mut File, AuditError> {
        let is_open = self
            .open
            .as_ref()
            .is_some_and(|(open_name, _)| open_name == name);

        if !is_open {
            let path: PathBuf = self.dir.join(name);
            let file: File = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|source| io_error(&path, source))?;

            self.open = Some((name.to_owned(), file));
            self.newest_name = Some(name.to_owned());
        } // End of if not is_open.

        match self.open.as_mut() {
            Some((_, file)) => Ok(file),
            None => Err(io_error(
                &self.dir,
                std::io::Error::other("audit file not open"),
            )),
        } // End of match open.
    } // End of fn file_for.

    /// Writes one line durably: write, flush, sync.
    fn write_line(&mut self, name: &str, buffer: &[u8]) -> Result<(), AuditError> {
        let path: PathBuf = self.dir.join(name);
        let file: &mut File = self.file_for(name)?;

        file.write_all(buffer)
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all())
            .map_err(|source| io_error(&path, source))
    } // End of fn write_line.
} // End of impl FileAuditSink.

impl AuditSink for FileAuditSink {
    fn append(&mut self, event: AuditEvent, time: FileTime) -> Result<AuditReceipt, AuditError> {
        if self.is_broken {
            let error = std::io::Error::other("an earlier append failed; reopen the audit log");

            return Err(io_error(&self.dir, error));
        } // End of if is_broken.

        let (seq, prev_hash) = next_link(self.head);
        let record = AuditRecord {
            seq,
            time,
            prev_hash,
            event,
        };
        let line: Vec<u8> = serde_json::to_vec(&record).map_err(AuditError::encode)?;
        let receipt = AuditReceipt {
            seq,
            hash: AuditHash::of_line(&line),
        };
        let mut buffer: Vec<u8> = line;
        let name: String = self.target_name(time);

        buffer.push(b'\n');

        if let Err(error) = self.write_line(&name, &buffer) {
            // A partial line may be on disk: no more appends until a reopen cuts it off.
            self.is_broken = true;
            return Err(error);
        } // End of if let Err write_line.

        self.head = Some(receipt);
        Ok(receipt)
    } // End of fn append.

    fn head(&self) -> Option<AuditReceipt> {
        self.head
    } // End of fn head.
} // End of impl AuditSink for FileAuditSink.

/// The audit file names in `dir`, oldest first (`YYYY-MM` sorts by time).
///
/// # Errors
///
/// [`AuditError::Io`] when the folder cannot be listed.
pub(crate) fn audit_file_names(dir: &Path) -> Result<Vec<String>, AuditError> {
    let entries = std::fs::read_dir(dir).map_err(|source| io_error(dir, source))?;
    let mut names: Vec<String> = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|source| io_error(dir, source))?;
        let name = entry.file_name();

        if let Some(name) = name.to_str().filter(|text| is_audit_file_name(text)) {
            names.push(name.to_owned());
        } // End of if let audit file name.
    } // End of for entry.

    names.sort();
    Ok(names)
} // End of fn audit_file_names.

/// True for `audit-YYYY-MM.jsonl`.
fn is_audit_file_name(name: &str) -> bool {
    let month: Option<&str> = name
        .strip_prefix(FILE_PREFIX)
        .and_then(|rest| rest.strip_suffix(FILE_SUFFIX));

    month.is_some_and(is_year_month)
} // End of fn is_audit_file_name.

/// True for `YYYY-MM` with digits.
fn is_year_month(text: &str) -> bool {
    let bytes: &[u8] = text.as_bytes();
    let is_shaped = bytes.len() == 7 && bytes.get(4) == Some(&b'-');
    let digits_only = bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || byte.is_ascii_digit());

    is_shaped && digits_only
} // End of fn is_year_month.

/// Cuts a last line that has no line break (a torn write) and returns how many bytes went.
fn cut_torn_tail(path: &Path) -> Result<u64, AuditError> {
    let bytes: Vec<u8> = std::fs::read(path).map_err(|source| io_error(path, source))?;
    let complete: usize = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    let torn: usize = bytes.len().saturating_sub(complete);
    let has_torn_tail = torn > 0;

    if has_torn_tail {
        let length: u64 = u64::try_from(complete).unwrap_or(u64::MAX);
        let file: File = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|source| io_error(path, source))?;

        file.set_len(length)
            .and_then(|()| file.sync_all())
            .map_err(|source| io_error(path, source))?;
    } // End of if has_torn_tail.

    Ok(u64::try_from(torn).unwrap_or(u64::MAX))
} // End of fn cut_torn_tail.

/// The receipt of the last complete record in `path`, or `None` for an empty file.
fn last_receipt(path: &Path) -> Result<Option<AuditReceipt>, AuditError> {
    let bytes: Vec<u8> = std::fs::read(path).map_err(|source| io_error(path, source))?;
    let lines: Vec<&[u8]> = complete_lines(&bytes);
    let Some(last) = lines.last() else {
        return Ok(None);
    }; // End of let-else last.
    let record: AuditRecord =
        serde_json::from_slice(last).map_err(|_| AuditError::ChainBroken {
            path: path.to_path_buf(),
            seq: u64::try_from(lines.len()).unwrap_or(u64::MAX),
        })?;
    let receipt = AuditReceipt {
        seq: record.seq,
        hash: AuditHash::of_line(last),
    };

    Ok(Some(receipt))
} // End of fn last_receipt.

/// The lines of `bytes` that end with a line break (without it).
pub(crate) fn complete_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = bytes.split(|byte| *byte == b'\n').collect();

    // The piece after the last break is empty or torn, never a complete line.
    lines.pop();
    lines
} // End of fn complete_lines.

/// `audit-YYYY-MM.jsonl` for the UTC month of `time`.
#[must_use]
pub(crate) fn file_name_for(time: FileTime) -> String {
    let (year, month) = year_month(time);

    format!("{FILE_PREFIX}{year:04}-{month:02}{FILE_SUFFIX}")
} // End of fn file_name_for.

/// The UTC year and month of `time` (civil-from-days on the proleptic Gregorian calendar).
fn year_month(time: FileTime) -> (i64, i64) {
    // time.0 / TICKS_PER_DAY is below 2^35, so it fits in i64.
    let days_since_1601: i64 = i64::try_from(time.0 / TICKS_PER_DAY).unwrap_or(i64::MAX);
    let shifted: i64 = days_since_1601 - DAYS_1601_TO_1970 + 719_468;
    let era: i64 = shifted.div_euclid(146_097);
    let day_of_era: i64 = shifted.rem_euclid(146_097);
    let year_of_era: i64 =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year: i64 = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index: i64 = (5 * day_of_year + 2) / 153;
    let is_before_march = month_index >= 10;
    let month: i64 = if is_before_march {
        month_index - 9
    } else {
        month_index + 3
    }; // End of if is_before_march.
    let year: i64 = year_of_era + era * 400 + i64::from(is_before_march);

    (year, month)
} // End of fn year_month.

/// An I/O error on `path`.
fn io_error(path: &Path, source: std::io::Error) -> AuditError {
    AuditError::Io {
        path: path.to_path_buf(),
        source,
    }
} // End of fn io_error.

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn at_unix(seconds: u64) -> FileTime {
        FileTime::from_system_time(UNIX_EPOCH + Duration::from_secs(seconds)).unwrap()
    }

    #[test]
    fn months_follow_the_calendar() {
        assert_eq!(year_month(at_unix(0)), (1970, 1));
        assert_eq!(year_month(at_unix(951_868_800)), (2000, 3));
        assert_eq!(year_month(at_unix(1_709_164_800)), (2024, 2));
        assert_eq!(year_month(at_unix(1_709_251_199)), (2024, 2));
        assert_eq!(year_month(at_unix(1_709_251_200)), (2024, 3));
        assert_eq!(file_name_for(at_unix(1_735_689_599)), "audit-2024-12.jsonl");
    } // End of fn months_follow_the_calendar.

    #[test]
    fn only_monthly_names_are_audit_files() {
        assert!(is_audit_file_name("audit-2026-12.jsonl"));
        assert!(!is_audit_file_name("audit-2026-1.jsonl"));
        assert!(!is_audit_file_name("notes.jsonl"));
        assert!(!is_audit_file_name("audit-2026x12.jsonl"));
    } // End of fn only_monthly_names_are_audit_files.

    #[test]
    fn complete_lines_drop_the_torn_tail() {
        let lines: Vec<&[u8]> = complete_lines(b"a\nb\nc");

        assert_eq!(lines, vec![b"a".as_slice(), b"b".as_slice()]);
    } // End of fn complete_lines_drop_the_torn_tail.
} // End of mod tests.
