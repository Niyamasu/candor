//! The result model of part H.2.7: what a recovery scan found and in what condition.

use std::path::PathBuf;

use candor_fs_parsers::carve::CarveFormat;
use candor_os::{ByteExtent, FileTime, WideText};
use serde::{Deserialize, Serialize};

/// A file system recovery can parse (ReFS is not supported: no public on-disk specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FsKind {
    /// NTFS.
    Ntfs,
    /// exFAT.
    Exfat,
    /// FAT32.
    Fat32,
} // End of enum FsKind.

/// Where a candidate was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RecoverySource {
    /// A `$I`/`$R` pair in the user's Recycle Bin.
    RecycleBin,
    /// A file in a Volume Shadow Copy snapshot.
    ShadowCopy,
    /// A deleted entry in file-system metadata.
    FileSystemEntry {
        /// The file system.
        file_system: FsKind,
    },
    /// A deep-scan hit (no name, path or dates).
    Carved {
        /// The format whose signature matched.
        format: CarveFormat,
    },
} // End of enum RecoverySource.

/// A candidate's number within one scan (0-based, in report order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CandidateId(pub u32);

/// How much of the original path survived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathState {
    /// The full path was rebuilt.
    Full,
    /// A parent was reused or lost: shown as `[Orphaned]\name`.
    Orphaned,
    /// No path (carved files).
    Unknown,
} // End of enum PathState.

/// The dates that survived (FILETIME); each is `None` when the source does not keep it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecoveredTimes {
    /// Creation.
    pub created: Option<FileTime>,
    /// Last write.
    pub modified: Option<FileTime>,
    /// Last access.
    pub accessed: Option<FileTime>,
    /// Last metadata change (NTFS MFT change time).
    pub changed: Option<FileTime>,
    /// Deletion (Recycle Bin `$I`).
    pub deleted: Option<FileTime>,
} // End of struct RecoveredTimes.

/// One piece of a candidate's content, in file order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "piece", rename_all = "kebab-case")]
pub enum DataPiece {
    /// Bytes stored on the source.
    Stored {
        /// Where.
        extent: ByteExtent,
    },
    /// A sparse run, read as zeroes.
    Zeroes {
        /// How many bytes.
        length: u64,
    },
} // End of enum DataPiece.

/// Where a candidate's content can be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "data", rename_all = "kebab-case")]
pub enum CandidateData {
    /// Pieces on the scanned block source; the content is their concatenation cut to the size.
    Pieces {
        /// The pieces, in file order.
        pieces: Vec<DataPiece>,
    },
    /// The bytes themselves (NTFS resident data).
    Resident {
        /// The content.
        bytes: Vec<u8>,
    },
    /// The `$R` file of a Recycle Bin pair (copied, the bin is untouched).
    RecycleBinFile {
        /// The `$R` path.
        #[serde(with = "crate::cleaning::wide_path")]
        data_path: PathBuf,
    },
    /// A file inside a shadow copy (copied out by the elevated helper).
    ShadowCopyFile {
        /// The snapshot device object.
        shadow_device: WideText,
        /// The volume-relative path.
        relative_path: WideText,
    },
    /// Nothing readable (no runlist, compressed or encrypted).
    Unreadable,
} // End of enum CandidateData.

/// Why only part of the content survived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartialReason {
    /// Some extents are allocated again or claimed by a live file.
    SomeExtentsReused,
    /// Some extents read as all zeroes.
    SomeExtentsZeroed,
    /// The surviving runs end before the recorded size, so the tail of the file is missing.
    RunsEndEarly,
} // End of enum PartialReason.

/// Why nothing can be recovered; always given with [`Condition::Unrecoverable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnrecoverableReason {
    /// Every extent is reused.
    AllExtentsReused,
    /// Every extent reads as zeroes ("likely trimmed").
    LikelyTrimmed,
    /// The entry has no runlist or first cluster left.
    NoRunlist,
    /// NTFS compressed data (not decoded).
    Compressed,
    /// EFS-encrypted data (not decoded).
    Encrypted,
} // End of enum UnrecoverableReason.

/// A candidate's condition (matched exhaustively everywhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "condition", rename_all = "kebab-case")]
pub enum Condition {
    /// Every extent is free and unclaimed.
    Intact,
    /// Some extents are reused or all-zero.
    PartiallyOverwritten {
        /// Why.
        reason: PartialReason,
    },
    /// Nothing usable is left.
    Unrecoverable {
        /// Why.
        reason: UnrecoverableReason,
    },
} // End of enum Condition.

/// Whether the content's structure was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "verification", rename_all = "kebab-case")]
pub enum Verification {
    /// The format validator accepted the whole file.
    StructureValid,
    /// The structure breaks at `offset`.
    StructureInvalid {
        /// The first offset that does not fit the format.
        offset: u64,
    },
    /// No validator applies; "Intact + NotCheckable" reads "intact by allocation, content not
    /// verified".
    NotCheckable,
} // End of enum Verification.

/// A fact the user should know about a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "note", rename_all = "kebab-case")]
pub enum CandidateNote {
    /// The chain was lost; the content is read as one contiguous run.
    AssumedContiguous,
    /// FAT32: the first cluster's high word was cleared and was chosen by content signature.
    FirstClusterGuessed,
    /// FAT32: the high word reads 0 on a volume with clusters above 0xFFFF and no free cluster
    /// with a known signature was found, so the content may start elsewhere (the low word is
    /// used as recorded).
    FirstClusterUnresolved,
    /// exFAT: the stored SetChecksum does not match (expected after deletion; confidence only).
    SetChecksumMismatch,
    /// NTFS: a parent record was reused, so the path is partial.
    ParentReused,
    /// Read from a live volume: a snapshot that may lag the OS cache.
    LiveVolumeSnapshot,
    /// A `$I` record without its `$R` partner.
    OrphanInfoRecord,
    /// A carved file was cut at `at` bytes (fragmented or at the size limit).
    CarvedTruncated {
        /// Where it was cut.
        at: u64,
    },
} // End of enum CandidateNote.

/// One found item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCandidate {
    /// Its number in the scan.
    pub id: CandidateId,
    /// Where it was found.
    pub source: RecoverySource,
    /// The file name, when it survived (exact UTF-16).
    pub name: Option<WideText>,
    /// The original path, when it survived (exact UTF-16).
    pub path: Option<WideText>,
    /// How much of the path survived.
    pub path_state: PathState,
    /// The size in bytes (the logical size the metadata recorded, or the carved length).
    pub size: u64,
    /// The dates that survived (`$STANDARD_INFORMATION` on NTFS).
    pub times: RecoveredTimes,
    /// NTFS `$FILE_NAME` times, shown next to [`RecoveryCandidate::times`].
    pub name_times: Option<RecoveredTimes>,
    /// Where the content can be read.
    pub data: CandidateData,
    /// The condition.
    pub condition: Condition,
    /// The structure check.
    pub verification: Verification,
    /// Facts the user should know.
    pub notes: Vec<CandidateNote>,
} // End of struct RecoveryCandidate.

impl RecoveryCandidate {
    /// True for "intact by allocation, content not verified" (Intact and NotCheckable).
    #[must_use]
    pub fn is_intact_unverified(&self) -> bool {
        let is_intact = self.condition == Condition::Intact;
        let is_unchecked = self.verification == Verification::NotCheckable;

        is_intact && is_unchecked
    } // End of fn is_intact_unverified.
} // End of impl RecoveryCandidate.
