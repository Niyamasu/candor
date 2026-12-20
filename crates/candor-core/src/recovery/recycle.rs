//! Recycle Bin recovery (part H.2.1): `$I`/`$R` pairs from the reader become candidates,
//! orphan `$I` records are reported as unrecoverable, and other users' folders that need
//! administrator rights are reported as limitations, never skipped silently.
//!
//! Restoring copies `$R` to another drive (the default; the bin is untouched), through
//! [`crate::recovery::restore`].

use candor_fs_parsers::recycle::{RecycleInfo, parse_info};
use candor_os::{
    FileTime, Limitation, LimitationSeverity, Message, OsError, RecycleBinEntry, RecycleBinFolder,
    RecycleBinListing, RecycleDataKind, RecycleFolderAccess, ToMessage, WideText,
};

use crate::limitation::needs_elevation;
use crate::recovery::model::{
    CandidateData, CandidateId, CandidateNote, Condition, PathState, RecoveredTimes,
    RecoveryCandidate, RecoverySource, UnrecoverableReason, Verification,
};

/// Message ids of this module (defined in `recovery.ftl`).
pub mod ids {
    /// "The Recycle Bin of { $sid } on { $drive } belongs to another user."
    pub const OTHER_USER_FOLDER: &str = "recovery-limit-recycle-other-user";
    /// "A Recycle Bin record ({ $path }) is damaged and was not read."
    pub const DAMAGED_RECORD: &str = "recovery-limit-recycle-damaged-record";
    /// "The record's format is not one Candor knows."
    pub const DAMAGED_RECORD_WHY: &str = "recovery-limit-recycle-damaged-record-why";
    /// "{ $count } deleted folders are in the Recycle Bin."
    pub const FOLDERS: &str = "recovery-limit-recycle-folders";
    /// "Folders are restored to their original place from the Recycle Bin itself."
    pub const FOLDERS_WHY: &str = "recovery-limit-recycle-folders-why";
    /// "Open the Recycle Bin and choose Restore for the folder."
    pub const FOLDERS_HOW: &str = "recovery-limit-recycle-folders-how";
    /// "Part of the Recycle Bin could not be listed."
    pub const LISTING_ISSUE_WHY: &str = "recovery-limit-recycle-listing-issue-why";
} // End of mod ids.

/// What the Recycle Bin holds, as candidates and limitations.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RecycleScan {
    /// One candidate per readable `$I` record of a file, numbered from 0 in listing order.
    pub candidates: Vec<RecoveryCandidate>,
    /// Folders needing admin, damaged records, folder entries and listing failures.
    pub limitations: Vec<Limitation>,
} // End of struct RecycleScan.

/// Turns a Recycle Bin listing into candidates and limitations.
#[must_use]
pub fn recycle_candidates(listing: &RecycleBinListing) -> RecycleScan {
    let mut scan = RecycleScan::default();
    let mut folder_entries: u64 = 0;

    for entry in &listing.entries {
        let is_folder = entry.data_kind == Some(RecycleDataKind::Directory);

        if is_folder {
            folder_entries = folder_entries.saturating_add(1);
            continue;
        } // End of if is_folder.

        add_entry(&mut scan, entry);
    } // End of for entry.

    scan.limitations
        .extend(folder_limitations(&listing.folders));
    scan.limitations
        .extend(listing.issues.iter().map(issue_limitation));

    if folder_entries > 0 {
        scan.limitations.push(folders_limitation(folder_entries));
    } // End of if folder_entries.

    scan
} // End of fn recycle_candidates.

/// Adds the candidate of one entry, or a limitation when its `$I` record does not parse.
fn add_entry(scan: &mut RecycleScan, entry: &RecycleBinEntry) {
    match parse_info(&entry.info_bytes) {
        Ok(info) => {
            let id = CandidateId(u32::try_from(scan.candidates.len()).unwrap_or(u32::MAX));
            let candidate: RecoveryCandidate = entry_candidate(id, entry, &info);

            scan.candidates.push(candidate);
        }
        Err(_) => {
            // The parse error is summarized by the limitation; the record bytes stay on disk.
            scan.limitations.push(damaged_record(entry));
        }
    } // End of match parse_info.
} // End of fn add_entry.

/// The candidate of a parsed `$I` record: with its `$R` it is intact; without, an orphan.
fn entry_candidate(
    id: CandidateId,
    entry: &RecycleBinEntry,
    info: &RecycleInfo,
) -> RecoveryCandidate {
    let path = WideText::from_units(info.original_path.clone());
    let name: Option<WideText> = file_name(&info.original_path);
    let times = RecoveredTimes {
        deleted: Some(FileTime(info.deleted_at)),
        ..RecoveredTimes::default()
    };
    let (data, condition, notes): (CandidateData, Condition, Vec<CandidateNote>) =
        match &entry.data_path {
            Some(data_path) => (
                CandidateData::RecycleBinFile {
                    data_path: data_path.clone(),
                },
                Condition::Intact,
                Vec::new(),
            ),
            None => (
                CandidateData::Unreadable,
                Condition::Unrecoverable {
                    reason: UnrecoverableReason::NoRunlist,
                },
                vec![CandidateNote::OrphanInfoRecord],
            ),
        }; // End of match data_path.

    RecoveryCandidate {
        id,
        source: RecoverySource::RecycleBin,
        name,
        path: Some(path),
        path_state: PathState::Full,
        size: info.original_size,
        times,
        name_times: None,
        data,
        condition,
        verification: Verification::NotCheckable,
        notes,
    }
} // End of fn entry_candidate.

/// The last component of a `\`- or `/`-separated path, if any.
fn file_name(units: &[u16]) -> Option<WideText> {
    let last: &[u16] = units
        .rsplit(|unit| *unit == u16::from(b'\\') || *unit == u16::from(b'/'))
        .next()?;
    let is_empty = last.is_empty();

    (!is_empty).then(|| WideText::from_units(last.to_vec()))
} // End of fn file_name.

/// One "needs admin" limitation per folder Candor could not read.
fn folder_limitations(folders: &[RecycleBinFolder]) -> Vec<Limitation> {
    folders
        .iter()
        .filter(|folder| folder.access == RecycleFolderAccess::NeedsElevation)
        .map(other_user_limitation)
        .collect()
} // End of fn folder_limitations.

/// "The Recycle Bin of this user needs administrator rights."
fn other_user_limitation(folder: &RecycleBinFolder) -> Limitation {
    let drive: String = folder.drive_root.display().to_string();
    let what = Message::new(ids::OTHER_USER_FOLDER)
        .with_arg("sid", folder.sid.to_string_lossy())
        .with_arg("drive", drive);

    needs_elevation(what)
} // End of fn other_user_limitation.

/// A record that did not parse.
fn damaged_record(entry: &RecycleBinEntry) -> Limitation {
    let path: String = entry.info_path.display().to_string();
    let what = Message::new(ids::DAMAGED_RECORD).with_arg("path", path);
    let why = Message::new(ids::DAMAGED_RECORD_WHY);

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn damaged_record.

/// A listing failure (for example a folder that vanished while listing).
fn issue_limitation(issue: &OsError) -> Limitation {
    let what: Message = issue.to_message();
    let why = Message::new(ids::LISTING_ISSUE_WHY);

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn issue_limitation.

/// Deleted folders are restored by the bin itself.
fn folders_limitation(count: u64) -> Limitation {
    let what = Message::new(ids::FOLDERS).with_arg("count", count);
    let why = Message::new(ids::FOLDERS_WHY);
    let how = Message::new(ids::FOLDERS_HOW);

    Limitation::new(what, why, LimitationSeverity::Info).with_how_to_enable(how)
} // End of fn folders_limitation.

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn v2_record(path: &str, size: u64) -> Vec<u8> {
        let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&2_u64.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&0x01DA_0000_0000_0001_u64.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(units.len()).unwrap().to_le_bytes());
        bytes.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
        bytes
    }

    fn entry(path: &str, data: Option<&str>) -> RecycleBinEntry {
        RecycleBinEntry {
            drive_root: PathBuf::from("D:\\"),
            sid: WideText::from_str_units("S-1-5-21-1"),
            info_path: PathBuf::from("D:\\$Recycle.Bin\\S-1-5-21-1\\$IABC.txt"),
            info_bytes: v2_record(path, 5),
            data_path: data.map(PathBuf::from),
            data_kind: data.map(|_| RecycleDataKind::File),
        }
    }

    #[test]
    fn pair_becomes_an_intact_candidate_with_path_and_time() {
        let listing = RecycleBinListing {
            entries: vec![entry(
                r"D:\docs\a.txt",
                Some(r"D:\$Recycle.Bin\S\$RABC.txt"),
            )],
            ..RecycleBinListing::default()
        };

        let scan = recycle_candidates(&listing);
        let candidate = &scan.candidates[0];

        assert_eq!(candidate.condition, Condition::Intact);
        assert_eq!(candidate.size, 5);
        assert_eq!(candidate.name, Some(WideText::from_str_units("a.txt")));
        assert_eq!(
            candidate.times.deleted,
            Some(FileTime(0x01DA_0000_0000_0001))
        );
        assert!(scan.limitations.is_empty());
    }

    #[test]
    fn orphan_info_is_unrecoverable_with_a_note() {
        let listing = RecycleBinListing {
            entries: vec![entry(r"D:\b.txt", None)],
            ..RecycleBinListing::default()
        };

        let candidate = &recycle_candidates(&listing).candidates[0];

        assert_eq!(candidate.data, CandidateData::Unreadable);
        assert_eq!(
            candidate.condition,
            Condition::Unrecoverable {
                reason: UnrecoverableReason::NoRunlist
            }
        );
        assert_eq!(candidate.notes, vec![CandidateNote::OrphanInfoRecord]);
    }

    #[test]
    fn folder_needing_admin_is_a_limitation_and_readable_one_is_not() {
        let folder = |sid: &str, access| RecycleBinFolder {
            drive_root: PathBuf::from("D:\\"),
            sid: WideText::from_str_units(sid),
            is_current_user: false,
            access,
        };
        let listing = RecycleBinListing {
            folders: vec![
                folder("S-1-5-21-2", RecycleFolderAccess::NeedsElevation),
                folder("S-1-5-21-3", RecycleFolderAccess::Readable),
            ],
            ..RecycleBinListing::default()
        };

        let scan = recycle_candidates(&listing);

        assert_eq!(scan.limitations.len(), 1);
        assert_eq!(scan.limitations[0].what().id(), ids::OTHER_USER_FOLDER);
        assert_eq!(
            scan.limitations[0].severity(),
            LimitationSeverity::Unavailable
        );
    }

    #[test]
    fn damaged_record_is_reported_not_dropped() {
        let mut bad = entry(r"D:\c.txt", Some("x"));
        bad.info_bytes.truncate(20);
        let listing = RecycleBinListing {
            entries: vec![bad, entry(r"D:\d.txt", Some("y"))],
            ..RecycleBinListing::default()
        };

        let scan = recycle_candidates(&listing);

        assert_eq!(scan.candidates.len(), 1);
        assert_eq!(scan.candidates[0].id, CandidateId(0));
        assert_eq!(scan.limitations[0].what().id(), ids::DAMAGED_RECORD);
    }

    #[test]
    fn folder_entries_are_counted_in_one_limitation() {
        let mut folder = entry(r"D:\dir", Some("z"));
        folder.data_kind = Some(RecycleDataKind::Directory);
        let listing = RecycleBinListing {
            entries: vec![folder],
            ..RecycleBinListing::default()
        };

        let scan = recycle_candidates(&listing);

        assert!(scan.candidates.is_empty());
        assert_eq!(scan.limitations[0].what().id(), ids::FOLDERS);
    }
}
