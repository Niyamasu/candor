//! The limits panel shown before every scan (part H.2.6): TRIM, overwritten space, encryption,
//! secure deletion, fragmentation and ReFS, filled in for the chosen source.
//!
//! The panel is a list of [`Limitation`] values with `recovery-limit-*` message ids; the CLI
//! and the GUI show it before a scan starts and cannot skip it. Drive facts come from the
//! part F types ([`DriveMedia`], [`TrimState`], [`ProtectionState`]).

use candor_os::{DriveMedia, Limitation, LimitationSeverity, Message, QueryAnswer};

use crate::disks::{ProtectionState, TrimState};
use crate::recovery::model::FsKind;

/// Message ids of the panel (defined in `recovery.ftl`).
pub mod ids {
    /// Overwritten free space cannot be read back.
    pub const OVERWRITE: &str = "recovery-limit-overwrite";
    /// Why: new writes reuse free space.
    pub const OVERWRITE_WHY: &str = "recovery-limit-overwrite-why";
    /// How: stop using the drive and image it first.
    pub const OVERWRITE_HOW: &str = "recovery-limit-overwrite-how";
    /// TRIM is on for this solid-state drive.
    pub const TRIM_ON: &str = "recovery-limit-trim-on";
    /// The TRIM setting or the drive type is unknown.
    pub const TRIM_UNKNOWN: &str = "recovery-limit-trim-unknown";
    /// TRIM is off or the drive spins: freed clusters keep their data until reused.
    pub const TRIM_OFF: &str = "recovery-limit-trim-off";
    /// Why: trimmed blocks read back as zeroes.
    pub const TRIM_WHY: &str = "recovery-limit-trim-why";
    /// The source is an image file: its TRIM history is not known.
    pub const IMAGE_SOURCE: &str = "recovery-limit-image-source";
    /// Why: an image keeps what the drive held when it was made.
    pub const IMAGE_SOURCE_WHY: &str = "recovery-limit-image-source-why";
    /// BitLocker protects this volume.
    pub const BITLOCKER: &str = "recovery-limit-bitlocker";
    /// Why: the unlocked volume reads as plaintext, a raw image holds ciphertext.
    pub const BITLOCKER_WHY: &str = "recovery-limit-bitlocker-why";
    /// EFS-encrypted and compressed files are not decoded.
    pub const ENCRYPTED_COMPRESSED: &str = "recovery-limit-encrypted-compressed";
    /// Why: Candor does not decode EFS or NTFS compression.
    pub const ENCRYPTED_COMPRESSED_WHY: &str = "recovery-limit-encrypted-compressed-why";
    /// Securely deleted files cannot be recovered.
    pub const SECURE_DELETE: &str = "recovery-limit-secure-delete";
    /// Why: their data was overwritten on purpose.
    pub const SECURE_DELETE_WHY: &str = "recovery-limit-secure-delete-why";
    /// Deep scan is reliable only for contiguous files.
    pub const FRAGMENTATION: &str = "recovery-limit-fragmentation";
    /// Why: a fragmented file is cut at the first cluster that belongs to something else.
    pub const FRAGMENTATION_WHY: &str = "recovery-limit-fragmentation-why";
    /// FAT32 loses the cluster chain of a deleted file.
    pub const FAT32_CHAIN: &str = "recovery-limit-fat32-chain";
    /// Why: FAT32 clears the chain on delete; only contiguous files come back whole.
    pub const FAT32_CHAIN_WHY: &str = "recovery-limit-fat32-chain-why";
    /// ReFS is not supported.
    pub const REFS: &str = "recovery-limit-refs";
    /// Why: no public on-disk specification.
    pub const REFS_WHY: &str = "recovery-limit-refs-why";
    /// No supported file system was recognized; only deep scan can search it.
    pub const UNKNOWN_FILE_SYSTEM: &str = "recovery-limit-unknown-file-system";
    /// Why: names and folders come from the file system.
    pub const UNKNOWN_FILE_SYSTEM_WHY: &str = "recovery-limit-unknown-file-system-why";
    /// This is the running system volume.
    pub const LIVE_SYSTEM: &str = "recovery-limit-live-system";
    /// Why: Windows keeps writing to it while Candor reads.
    pub const LIVE_SYSTEM_WHY: &str = "recovery-limit-live-system-why";
    /// How: image it first (`candor recover image`), then scan the image.
    pub const IMAGE_FIRST_HOW: &str = "recovery-limit-image-first-how";
} // End of mod ids.

/// What is known about the drive behind a live volume (part F).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveFacts {
    /// Solid state or spinning, when the drive answers.
    pub media: QueryAnswer<DriveMedia>,
    /// Whether the drive supports TRIM, when it answers.
    pub trim_supported: QueryAnswer<bool>,
    /// The OS TRIM setting for the volume's file system.
    pub trim: TrimState,
    /// BitLocker protection of the volume.
    pub bitlocker: ProtectionState,
} // End of struct DriveFacts.

/// The chosen source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitsSource {
    /// A mounted volume, read live.
    Volume {
        /// The drive's facts.
        drive: DriveFacts,
        /// True for the running Windows volume.
        is_system_volume: bool,
    },
    /// A raw image file or an attached virtual disk.
    ImageFile,
} // End of enum LimitsSource.

/// The file system found on the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceFileSystem {
    /// NTFS, exFAT or FAT32.
    Supported(FsKind),
    /// ReFS: unsupported.
    Refs,
    /// Nothing recognized.
    Unknown,
} // End of enum SourceFileSystem.

/// The panel's input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsInput {
    /// The source.
    pub source: LimitsSource,
    /// Its file system.
    pub file_system: SourceFileSystem,
} // End of struct LimitsInput.

/// The limits panel for `input`, in display order: source-specific entries first, then the
/// limits that hold for every source.
#[must_use]
pub fn limits_panel(input: &LimitsInput) -> Vec<Limitation> {
    let mut panel: Vec<Limitation> = Vec::new();

    panel.extend(file_system_limits(input.file_system));
    panel.extend(source_limits(&input.source));
    panel.push(overwrite_limit());
    panel.push(simple(
        ids::ENCRYPTED_COMPRESSED,
        ids::ENCRYPTED_COMPRESSED_WHY,
        LimitationSeverity::Partial,
    ));
    panel.push(simple(
        ids::SECURE_DELETE,
        ids::SECURE_DELETE_WHY,
        LimitationSeverity::Info,
    ));
    panel.push(simple(
        ids::FRAGMENTATION,
        ids::FRAGMENTATION_WHY,
        LimitationSeverity::Info,
    ));
    panel
} // End of fn limits_panel.

/// ReFS, unknown file systems and FAT32 chains.
fn file_system_limits(file_system: SourceFileSystem) -> Option<Limitation> {
    match file_system {
        SourceFileSystem::Refs => Some(simple(
            ids::REFS,
            ids::REFS_WHY,
            LimitationSeverity::Unavailable,
        )),
        SourceFileSystem::Unknown => Some(simple(
            ids::UNKNOWN_FILE_SYSTEM,
            ids::UNKNOWN_FILE_SYSTEM_WHY,
            LimitationSeverity::Partial,
        )),
        SourceFileSystem::Supported(FsKind::Fat32) => Some(simple(
            ids::FAT32_CHAIN,
            ids::FAT32_CHAIN_WHY,
            LimitationSeverity::Partial,
        )),
        SourceFileSystem::Supported(FsKind::Ntfs | FsKind::Exfat) => None,
    } // End of match file_system.
} // End of fn file_system_limits.

/// TRIM, BitLocker and the live system volume, or the image note.
fn source_limits(source: &LimitsSource) -> Vec<Limitation> {
    match source {
        LimitsSource::Volume {
            drive,
            is_system_volume,
        } => volume_limits(drive, *is_system_volume),
        LimitsSource::ImageFile => vec![simple(
            ids::IMAGE_SOURCE,
            ids::IMAGE_SOURCE_WHY,
            LimitationSeverity::Info,
        )],
    } // End of match source.
} // End of fn source_limits.

/// The entries of a live volume.
fn volume_limits(drive: &DriveFacts, is_system_volume: bool) -> Vec<Limitation> {
    let mut limits: Vec<Limitation> = vec![trim_limit(drive)];
    let is_protected = drive.bitlocker == ProtectionState::On;

    if is_protected {
        limits.push(simple(
            ids::BITLOCKER,
            ids::BITLOCKER_WHY,
            LimitationSeverity::Info,
        ));
    } // End of if is_protected.

    if is_system_volume {
        limits.push(live_system_limit());
    } // End of if is_system_volume.

    limits
} // End of fn volume_limits.

/// How TRIM affects this drive, from its media, TRIM support and the OS setting.
fn trim_limit(drive: &DriveFacts) -> Limitation {
    let exposure: TrimExposure = trim_exposure(drive);
    let (what, severity): (&'static str, LimitationSeverity) = match exposure {
        TrimExposure::Trimmed => (ids::TRIM_ON, LimitationSeverity::Partial),
        TrimExposure::Unknown => (ids::TRIM_UNKNOWN, LimitationSeverity::Partial),
        TrimExposure::NotTrimmed => (ids::TRIM_OFF, LimitationSeverity::Info),
    }; // End of match exposure.

    simple(what, ids::TRIM_WHY, severity)
} // End of fn trim_limit.

/// Whether freed clusters are likely trimmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrimExposure {
    /// A solid-state drive with TRIM supported and enabled.
    Trimmed,
    /// Some fact is unknown.
    Unknown,
    /// A spinning drive, a drive without TRIM, or TRIM disabled.
    NotTrimmed,
} // End of enum TrimExposure.

/// Decides the exposure: any "no" fact wins, then any unknown fact.
fn trim_exposure(drive: &DriveFacts) -> TrimExposure {
    let media: Option<DriveMedia> = answered(&drive.media);
    let supported: Option<bool> = answered(&drive.trim_supported);
    let is_spinning = media == Some(DriveMedia::Hdd);
    let is_unsupported = supported == Some(false);
    let is_disabled = drive.trim == TrimState::Disabled;
    let is_unknown = media.is_none() || supported.is_none() || drive.trim == TrimState::Unknown;

    if is_spinning || is_unsupported || is_disabled {
        TrimExposure::NotTrimmed
    } else if is_unknown {
        TrimExposure::Unknown
    } else {
        TrimExposure::Trimmed
    } // End of if is_spinning.
} // End of fn trim_exposure.

/// The value of an answered query.
fn answered<T: Copy>(answer: &QueryAnswer<T>) -> Option<T> {
    match answer {
        QueryAnswer::Answered(value) => Some(*value),
        QueryAnswer::NotSupported { .. } => None,
    } // End of match answer.
} // End of fn answered.

/// Overwritten space, with the "stop using the drive, image it first" advice.
fn overwrite_limit() -> Limitation {
    simple(
        ids::OVERWRITE,
        ids::OVERWRITE_WHY,
        LimitationSeverity::Partial,
    )
    .with_how_to_enable(Message::new(ids::OVERWRITE_HOW))
} // End of fn overwrite_limit.

/// The running system volume: image it first.
fn live_system_limit() -> Limitation {
    simple(
        ids::LIVE_SYSTEM,
        ids::LIVE_SYSTEM_WHY,
        LimitationSeverity::Partial,
    )
    .with_how_to_enable(Message::new(ids::IMAGE_FIRST_HOW))
} // End of fn live_system_limit.

/// A limitation with no arguments.
fn simple(what: &'static str, why: &'static str, severity: LimitationSeverity) -> Limitation {
    Limitation::new(Message::new(what), Message::new(why), severity)
} // End of fn simple.

#[cfg(test)]
mod tests {
    use super::*;

    fn ssd(trim: TrimState) -> DriveFacts {
        DriveFacts {
            media: QueryAnswer::Answered(DriveMedia::Ssd),
            trim_supported: QueryAnswer::Answered(true),
            trim,
            bitlocker: ProtectionState::Off,
        }
    }

    fn ids_of(panel: &[Limitation]) -> Vec<&str> {
        panel
            .iter()
            .map(|limitation| limitation.what().id())
            .collect()
    }

    fn volume(drive: DriveFacts, is_system_volume: bool) -> LimitsInput {
        LimitsInput {
            source: LimitsSource::Volume {
                drive,
                is_system_volume,
            },
            file_system: SourceFileSystem::Supported(FsKind::Ntfs),
        }
    }

    #[test]
    fn ssd_with_trim_on_warns_and_hdd_does_not() {
        let mut hdd = ssd(TrimState::Enabled);
        hdd.media = QueryAnswer::Answered(DriveMedia::Hdd);

        assert!(
            ids_of(&limits_panel(&volume(ssd(TrimState::Enabled), false))).contains(&ids::TRIM_ON)
        );
        assert!(ids_of(&limits_panel(&volume(hdd, false))).contains(&ids::TRIM_OFF));
        assert!(
            ids_of(&limits_panel(&volume(ssd(TrimState::Disabled), false)))
                .contains(&ids::TRIM_OFF)
        );
    }

    #[test]
    fn unknown_media_or_setting_says_unknown() {
        let mut drive = ssd(TrimState::Enabled);
        drive.media = QueryAnswer::NotSupported { os_code: None };

        assert!(ids_of(&limits_panel(&volume(drive, false))).contains(&ids::TRIM_UNKNOWN));
        assert!(
            ids_of(&limits_panel(&volume(ssd(TrimState::Unknown), false)))
                .contains(&ids::TRIM_UNKNOWN)
        );
    }

    #[test]
    fn live_system_volume_advises_image_first_and_other_volumes_do_not() {
        let system = limits_panel(&volume(ssd(TrimState::Enabled), true));
        let other = limits_panel(&volume(ssd(TrimState::Enabled), false));
        let live = system
            .iter()
            .find(|limitation| limitation.what().id() == ids::LIVE_SYSTEM)
            .unwrap();

        assert_eq!(
            live.how_to_enable().map(Message::id),
            Some(ids::IMAGE_FIRST_HOW)
        );
        assert!(!ids_of(&other).contains(&ids::LIVE_SYSTEM));
    }

    #[test]
    fn refs_is_unavailable_and_fat32_warns_about_chains() {
        let mut refs = volume(ssd(TrimState::Enabled), false);
        refs.file_system = SourceFileSystem::Refs;
        let fat = LimitsInput {
            source: LimitsSource::ImageFile,
            file_system: SourceFileSystem::Supported(FsKind::Fat32),
        };

        let refs_panel = limits_panel(&refs);

        assert_eq!(refs_panel[0].what().id(), ids::REFS);
        assert_eq!(refs_panel[0].severity(), LimitationSeverity::Unavailable);
        assert!(ids_of(&limits_panel(&fat)).contains(&ids::FAT32_CHAIN));
        assert!(ids_of(&limits_panel(&fat)).contains(&ids::IMAGE_SOURCE));
    }

    #[test]
    fn bitlocker_is_named_only_when_protection_is_on() {
        let mut drive = ssd(TrimState::Enabled);
        drive.bitlocker = ProtectionState::On;

        assert!(ids_of(&limits_panel(&volume(drive, false))).contains(&ids::BITLOCKER));
        assert!(
            !ids_of(&limits_panel(&volume(ssd(TrimState::Enabled), false)))
                .contains(&ids::BITLOCKER)
        );
    }

    #[test]
    fn every_panel_states_the_general_limits_with_recovery_ids() {
        let panel = limits_panel(&LimitsInput {
            source: LimitsSource::ImageFile,
            file_system: SourceFileSystem::Supported(FsKind::Exfat),
        });
        let found = ids_of(&panel);

        for id in [
            ids::OVERWRITE,
            ids::ENCRYPTED_COMPRESSED,
            ids::SECURE_DELETE,
            ids::FRAGMENTATION,
        ] {
            assert!(found.contains(&id), "{id}");
        }
        assert!(found.iter().all(|id| id.starts_with("recovery-limit-")));
    }
}
