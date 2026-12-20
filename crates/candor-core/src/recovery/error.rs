//! The recovery error.

use candor_fs_parsers::FormatError;
use candor_os::{BlockError, Message, OsError, ToMessage};

use crate::audit::AuditError;
use crate::elevation::ProtocolError;

/// The step a block read or parse belonged to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecoveryStep {
    /// Reading the boot sector to find the file system.
    DetectFileSystem,
    /// Reading file-system metadata (MFT, FAT, directories, bitmaps).
    ReadMetadata,
    /// Reading a candidate's content.
    ReadContent,
    /// Checking an extent's allocation and zeroes.
    CheckAllocation,
    /// Deep scan.
    Carve,
    /// Writing a recovered file.
    WriteFile,
} // End of enum RecoveryStep.

impl RecoveryStep {
    /// The Fluent selector of the step.
    #[must_use]
    pub fn selector(self) -> &'static str {
        match self {
            Self::DetectFileSystem => "detect-file-system",
            Self::ReadMetadata => "read-metadata",
            Self::ReadContent => "read-content",
            Self::CheckAllocation => "check-allocation",
            Self::Carve => "carve",
            Self::WriteFile => "write-file",
        } // End of match self.
    } // End of fn selector.
} // End of impl RecoveryStep.

/// The on-disk structure a parse failure belongs to (each has its own plain-language name in
/// `recovery.ftl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecoveryStructure {
    /// The NTFS boot sector.
    NtfsBootSector,
    /// `$MFT` record 0 (the map of the file table itself).
    NtfsMftRecord,
    /// The NTFS cluster bitmap (`$Bitmap`).
    NtfsBitmap,
    /// The FAT32 boot sector.
    FatBootSector,
    /// The FAT32 allocation table.
    FatTable,
    /// A FAT32 folder.
    FatFolder,
    /// The exFAT boot sector.
    ExfatBootSector,
    /// The exFAT allocation table.
    ExfatTable,
    /// The exFAT allocation bitmap.
    ExfatBitmap,
    /// An exFAT folder.
    ExfatFolder,
} // End of enum RecoveryStructure.

impl RecoveryStructure {
    /// The Fluent selector of the structure.
    #[must_use]
    pub fn selector(self) -> &'static str {
        match self {
            Self::NtfsBootSector => "ntfs-boot-sector",
            Self::NtfsMftRecord => "ntfs-mft-record",
            Self::NtfsBitmap => "ntfs-bitmap",
            Self::FatBootSector => "fat-boot-sector",
            Self::FatTable => "fat-table",
            Self::FatFolder => "fat-folder",
            Self::ExfatBootSector => "exfat-boot-sector",
            Self::ExfatTable => "exfat-table",
            Self::ExfatBitmap => "exfat-bitmap",
            Self::ExfatFolder => "exfat-folder",
        } // End of match self.
    } // End of fn selector.

    /// The structure's technical name, for diagnostics (the parser's `format` field); never
    /// shown to the user, who sees the translated selector.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::NtfsBootSector => "ntfs boot sector",
            Self::NtfsMftRecord => "ntfs $MFT record 0",
            Self::NtfsBitmap => "ntfs $Bitmap",
            Self::FatBootSector => "FAT32 boot sector",
            Self::FatTable => "FAT32 allocation table",
            Self::FatFolder => "FAT32 folder",
            Self::ExfatBootSector => "exFAT boot sector",
            Self::ExfatTable => "exFAT allocation table",
            Self::ExfatBitmap => "exFAT allocation bitmap",
            Self::ExfatFolder => "exFAT folder",
        } // End of match self.
    } // End of fn name.
} // End of impl RecoveryStructure.

/// A recovery failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryError {
    /// A block read failed.
    #[error("block read failed during {step:?}")]
    Block {
        /// The step.
        step: RecoveryStep,
        /// The read error.
        source: BlockError,
    },
    /// A structure did not parse.
    #[error("{} is not valid", .structure.name())]
    Format {
        /// The structure.
        structure: RecoveryStructure,
        /// The parse error.
        source: FormatError,
    },
    /// No supported file system was found and whole-source carving was not chosen.
    #[error("no supported file system was found")]
    UnknownFileSystem,
    /// An OS operation failed.
    #[error(transparent)]
    Os(#[from] OsError),
    /// The destination is on the source volume.
    #[error("the destination is on the source volume")]
    DestinationOnSourceVolume,
    /// The destination is on another partition of a source disk.
    #[error("the destination is on the source disk")]
    DestinationOnSourceDisk,
    /// The confirmation's hash does not match the plan.
    #[error("the confirmation does not match the plan")]
    PlanHashMismatch,
    /// A confirmed id is not in the plan.
    #[error("candidate {0} is not in the plan")]
    UnknownCandidate(u32),
    /// Nothing was confirmed.
    #[error("nothing was confirmed")]
    NothingConfirmed,
    /// The elevated helper's exchange failed.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// The caller cancelled.
    #[error("operation cancelled")]
    Cancelled,
    /// The recovery plan could not be encoded for hashing.
    #[error("the recovery plan could not be encoded: {0}")]
    PlanEncode(String),
    /// Every collision suffix up to the limit is taken at the destination.
    #[error("no free destination name was found")]
    DestinationNameExhausted,
    /// The shadow copy named by a candidate is not among the listed shadow copies.
    #[error("the shadow copy of a candidate is not available")]
    ShadowCopyUnavailable,
    /// The candidate's content needs a block source that the restore was not given.
    #[error("the candidate's source is not open")]
    SourceNotOpen,
    /// An item's audit entry could not be appended; the restore stopped after that item.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// The plan's source no longer matches: the plan file was edited, or the image file was
    /// replaced or changed since the scan.
    #[error("the source of the recovery plan changed")]
    SourceChanged,
    /// The stored pieces ended before the file's recorded size.
    #[error("only {streamed} of {expected} bytes could be read")]
    ContentCutShort {
        /// The size the metadata recorded.
        expected: u64,
        /// The bytes the pieces held.
        streamed: u64,
    },
    /// The recovery metrics could not be encoded.
    #[error("the recovery metrics could not be encoded: {0}")]
    MetricsEncode(String),
    /// The recovery metrics file could not be written.
    #[error("the recovery metrics file could not be written")]
    MetricsWrite {
        /// The I/O error.
        source: std::io::Error,
    },
} // End of enum RecoveryError.

impl RecoveryError {
    /// Wraps a plan encoding failure.
    #[must_use]
    pub fn plan_encode(error: serde_json::Error) -> Self {
        Self::PlanEncode(error.to_string())
    } // End of fn plan_encode.
} // End of impl RecoveryError.

impl ToMessage for RecoveryError {
    fn to_message(&self) -> Message {
        match self {
            Self::Block { step, .. } => {
                Message::new("recovery-error-block").with_arg("step", step.selector())
            }
            Self::Format { structure, .. } => {
                Message::new("recovery-error-format").with_arg("structure", structure.selector())
            }
            Self::UnknownFileSystem => Message::new("recovery-error-unknown-file-system"),
            Self::Os(error) => error.to_message(),
            Self::DestinationOnSourceVolume => {
                Message::new("recovery-error-destination-same-volume")
            }
            Self::DestinationOnSourceDisk => Message::new("recovery-error-destination-same-disk"),
            Self::PlanHashMismatch => Message::new("recovery-error-plan-mismatch"),
            Self::UnknownCandidate(id) => {
                Message::new("recovery-error-unknown-candidate").with_arg("id", *id)
            }
            Self::NothingConfirmed => Message::new("recovery-error-nothing-confirmed"),
            Self::Protocol(error) => error.to_message(),
            Self::Cancelled => Message::new("error-cancelled"),
            Self::PlanEncode(_) => Message::new("recovery-error-plan-encode"),
            Self::DestinationNameExhausted => Message::new("recovery-error-name-exhausted"),
            Self::ShadowCopyUnavailable => Message::new("recovery-error-shadow-unavailable"),
            Self::SourceNotOpen => Message::new("recovery-error-source-not-open"),
            Self::Audit(error) => error.to_message(),
            Self::SourceChanged => Message::new("recovery-error-source-changed"),
            Self::ContentCutShort { expected, streamed } => {
                Message::new("recovery-error-content-cut-short")
                    .with_arg("expected", *expected)
                    .with_arg("streamed", *streamed)
            }
            Self::MetricsEncode(_) => Message::new("recovery-error-metrics-encode"),
            Self::MetricsWrite { .. } => Message::new("recovery-error-metrics-write"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for RecoveryError.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_errors_name_their_step() {
        let error = RecoveryError::Block {
            step: RecoveryStep::ReadMetadata,
            source: BlockError::Cancelled,
        };

        assert_eq!(error.to_message().id(), "recovery-error-block");
    }
}
