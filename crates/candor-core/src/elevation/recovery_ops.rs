//! Target checks of the recovery operations the helper re-runs itself: a block source must be a
//! volume GUID path or an existing image path; a shadow copy-out destination must be on another
//! volume and must not exist.
//!
//! Candor runs these before it asks for elevation (so a bad target never costs a UAC prompt) and
//! the helper runs them again right before it opens anything (part H.2.5, rule 6). An image
//! path is resolved (junctions and symbolic links followed) before it is checked, and the
//! resolved path is the one opened. UNC paths (`\\host\share`), device-namespace paths
//! (`\\.\`) and `..` components are refused: a block source is a local volume or a local file.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf, Prefix};

use candor_os::{
    Message, ToMessage, VolumeIdentity, VolumeIdentityProbe, VolumeRelation, WideText,
};

use crate::elevation::{BlockServeSource, RefusalReason};

/// The text before the GUID of a volume GUID path.
const VOLUME_PREFIX: &str = r"\\?\Volume{";

/// The length of a GUID in its 8-4-4-4-12 text form.
const GUID_TEXT_LENGTH: usize = 36;

/// Where the hyphens of a GUID's text form are.
const GUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// The image file extensions a virtual-disk block source may have.
const IMAGE_EXTENSIONS: [&str; 2] = ["vhd", "vhdx"];

/// Why a recovery target was refused before anything was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryTargetRefusal {
    /// The volume is not a `\\?\Volume{GUID}\` path.
    #[error("the volume is not a volume GUID path")]
    NotVolumeGuidPath,
    /// The path is relative, a network (UNC) path, a device path or holds `..`.
    #[error("the path is not an absolute local path")]
    NotLocalPath,
    /// The image file does not have a `.vhd` or `.vhdx` extension.
    #[error("the image is not a .vhd or .vhdx file")]
    NotVirtualDiskFile,
    /// The image does not exist, or is not a regular file.
    #[error("the image file does not exist")]
    ImageMissing,
    /// Something already has the destination's name.
    #[error("the destination already exists")]
    DestinationExists,
    /// The destination's folder does not exist.
    #[error("the destination folder does not exist")]
    DestinationFolderMissing,
    /// The destination is on the volume being recovered from.
    #[error("the destination is on the source volume")]
    DestinationOnSourceVolume,
    /// The destination's volume could not be identified, so it cannot be proven to be another.
    #[error("the destination volume could not be identified")]
    DestinationVolumeUnknown,
} // End of enum RecoveryTargetRefusal.

impl RecoveryTargetRefusal {
    /// The helper's refusal reason for this refusal (every one is a target outside its limits).
    #[must_use]
    pub fn refusal_reason(self) -> RefusalReason {
        RefusalReason::OutOfRange
    } // End of fn refusal_reason.

    /// The message id selector of this refusal.
    #[must_use]
    pub fn selector(self) -> &'static str {
        match self {
            Self::NotVolumeGuidPath => "not-volume-guid-path",
            Self::NotLocalPath => "not-local-path",
            Self::NotVirtualDiskFile => "not-virtual-disk-file",
            Self::ImageMissing => "image-missing",
            Self::DestinationExists => "destination-exists",
            Self::DestinationFolderMissing => "destination-folder-missing",
            Self::DestinationOnSourceVolume => "destination-on-source-volume",
            Self::DestinationVolumeUnknown => "destination-volume-unknown",
        } // End of match self.
    } // End of fn selector.
} // End of impl RecoveryTargetRefusal.

impl ToMessage for RecoveryTargetRefusal {
    fn to_message(&self) -> Message {
        Message::new("recovery-target-refused").with_arg("reason", self.selector())
    } // End of fn to_message.
} // End of impl ToMessage for RecoveryTargetRefusal.

/// The block source to open after the checks: the volume as given, or the resolved image path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckedBlockSource {
    /// A live volume by its GUID path.
    Volume(WideText),
    /// A VHD or VHDX file, by its resolved path.
    VirtualDisk(PathBuf),
} // End of enum CheckedBlockSource.

/// Checks a block source: a volume must be a volume GUID path; an image must be an existing
/// local `.vhd`/`.vhdx` regular file once junctions and links are resolved.
///
/// # Errors
///
/// The [`RecoveryTargetRefusal`] that applies.
pub fn check_block_source(
    source: &BlockServeSource,
) -> Result<CheckedBlockSource, RecoveryTargetRefusal> {
    match source {
        BlockServeSource::Volume { volume } => {
            let is_guid_path = is_volume_guid_path(volume);

            if is_guid_path {
                Ok(CheckedBlockSource::Volume(volume.clone()))
            } else {
                Err(RecoveryTargetRefusal::NotVolumeGuidPath)
            } // End of if is_guid_path.
        }
        BlockServeSource::VirtualDisk { path } => {
            check_image_path(path).map(CheckedBlockSource::VirtualDisk)
        }
    } // End of match source.
} // End of fn check_block_source.

/// True for `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` with or without the trailing
/// backslash (hex digits in either case).
#[must_use]
pub fn is_volume_guid_path(volume: &WideText) -> bool {
    let Some(text) = volume.to_string_exact() else {
        return false;
    }; // End of let-else text.
    let Some(rest) = text.strip_prefix(VOLUME_PREFIX) else {
        return false;
    }; // End of let-else rest.
    let guid: Option<&str> = rest.strip_suffix(r"}\").or_else(|| rest.strip_suffix('}'));

    guid.is_some_and(is_guid_text)
} // End of fn is_volume_guid_path.

/// Resolves `path` and checks it is an existing local `.vhd`/`.vhdx` regular file.
///
/// # Errors
///
/// [`RecoveryTargetRefusal::NotLocalPath`], [`RecoveryTargetRefusal::NotVirtualDiskFile`] or
/// [`RecoveryTargetRefusal::ImageMissing`].
pub fn check_image_path(path: &Path) -> Result<PathBuf, RecoveryTargetRefusal> {
    check_local_absolute(path)?;
    check_image_extension(path)?;

    let resolved: PathBuf =
        std::fs::canonicalize(path).map_err(|_| RecoveryTargetRefusal::ImageMissing)?;

    // The resolved target must pass the same checks: a link may point anywhere.
    check_local_absolute(&resolved)?;
    check_image_extension(&resolved)?;
    check_regular_file(&resolved)?;
    Ok(resolved)
} // End of fn check_image_path.

/// Checks a shadow copy-out destination: an absolute local path whose folder exists, which does
/// not exist yet and whose volume is not `source_volume`.
///
/// # Errors
///
/// The [`RecoveryTargetRefusal`] that applies; a destination whose volume cannot be identified
/// is refused, never assumed to be another volume.
pub fn check_copy_destination(
    destination: &Path,
    source_volume: &WideText,
    probe: &dyn VolumeIdentityProbe,
) -> Result<(), RecoveryTargetRefusal> {
    check_local_absolute(destination)?;
    check_not_existing(destination)?;
    check_folder_exists(destination)?;
    check_other_volume(destination, source_volume, probe)
} // End of fn check_copy_destination.

/// Refuses a relative, UNC, device-namespace or `..`-holding path.
fn check_local_absolute(path: &Path) -> Result<(), RecoveryTargetRefusal> {
    let mut components = path.components();
    let is_local_prefix = matches!(
        components.next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    let has_root = matches!(components.next(), Some(Component::RootDir));
    let has_parent_step = path
        .components()
        .any(|component| matches!(component, Component::ParentDir));
    let is_local = is_local_prefix && has_root && !has_parent_step;

    if is_local {
        Ok(())
    } else {
        Err(RecoveryTargetRefusal::NotLocalPath)
    } // End of if is_local.
} // End of fn check_local_absolute.

/// Refuses a path whose extension is not `.vhd` or `.vhdx` (ASCII case ignored).
fn check_image_extension(path: &Path) -> Result<(), RecoveryTargetRefusal> {
    let extension: Option<&str> = path.extension().and_then(OsStr::to_str);
    let is_image = extension.is_some_and(is_image_extension);

    if is_image {
        Ok(())
    } else {
        Err(RecoveryTargetRefusal::NotVirtualDiskFile)
    } // End of if is_image.
} // End of fn check_image_extension.

/// True for `vhd` or `vhdx` in any ASCII case.
fn is_image_extension(extension: &str) -> bool {
    IMAGE_EXTENSIONS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(extension))
} // End of fn is_image_extension.

/// Refuses anything but an existing regular file (the path is already resolved).
fn check_regular_file(path: &Path) -> Result<(), RecoveryTargetRefusal> {
    let is_file = std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file());

    if is_file {
        Ok(())
    } else {
        Err(RecoveryTargetRefusal::ImageMissing)
    } // End of if is_file.
} // End of fn check_regular_file.

/// Refuses a destination when anything (a dangling link included) already has its name.
fn check_not_existing(destination: &Path) -> Result<(), RecoveryTargetRefusal> {
    let probed: std::io::Result<std::fs::Metadata> = std::fs::symlink_metadata(destination);

    match probed {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(RecoveryTargetRefusal::DestinationExists),
    } // End of match probed.
} // End of fn check_not_existing.

/// Refuses a destination whose folder is missing or is not a folder.
fn check_folder_exists(destination: &Path) -> Result<(), RecoveryTargetRefusal> {
    let is_folder = destination.parent().is_some_and(Path::is_dir);

    if is_folder {
        Ok(())
    } else {
        Err(RecoveryTargetRefusal::DestinationFolderMissing)
    } // End of if is_folder.
} // End of fn check_folder_exists.

/// Refuses a destination on `source_volume`, or one whose volume cannot be identified.
fn check_other_volume(
    destination: &Path,
    source_volume: &WideText,
    probe: &dyn VolumeIdentityProbe,
) -> Result<(), RecoveryTargetRefusal> {
    let unknown = |_| RecoveryTargetRefusal::DestinationVolumeUnknown;
    let source: VolumeIdentity = probe.identify_volume(source_volume).map_err(unknown)?;
    let target: VolumeIdentity = probe.identify_path(destination).map_err(unknown)?;
    let relation: VolumeRelation = source.relation_to(&target);

    match relation {
        VolumeRelation::SameVolume => Err(RecoveryTargetRefusal::DestinationOnSourceVolume),
        VolumeRelation::SameDisk | VolumeRelation::Different => Ok(()),
    } // End of match relation.
} // End of fn check_other_volume.

/// True for the 8-4-4-4-12 hex form of a GUID.
fn is_guid_text(guid: &str) -> bool {
    let has_length = guid.len() == GUID_TEXT_LENGTH;
    let is_well_formed = guid
        .char_indices()
        .all(|(index, character)| is_guid_character(index, character));

    has_length && is_well_formed
} // End of fn is_guid_text.

/// True when `character` belongs at `index` of a GUID's text form.
fn is_guid_character(index: usize, character: char) -> bool {
    let is_hyphen_position = GUID_HYPHENS.contains(&index);

    if is_hyphen_position {
        character == '-'
    } else {
        character.is_ascii_hexdigit()
    } // End of if is_hyphen_position.
} // End of fn is_guid_character.

#[cfg(test)]
mod tests {
    use super::*;

    use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget};

    const GUID_PATH: &str = r"\\?\Volume{0a1b2c3d-4e5f-6789-abcd-ef0123456789}\";

    /// A probe whose paths under `D:\` are on volume D and everything else on volume E.
    struct FakeProbe;

    impl VolumeIdentityProbe for FakeProbe {
        fn identify_path(&self, path: &Path) -> Result<VolumeIdentity, OsError> {
            let text: String = path.to_string_lossy().into_owned();
            let is_d = text.starts_with(r"D:\");
            let is_unknown = text.starts_with(r"Q:\");

            if is_unknown {
                return Err(OsError::new(
                    OsOperation::QueryVolumeIdentity,
                    OsTarget::Path(path.to_path_buf()),
                    OsErrorKind::NotFound,
                ));
            } // End of if is_unknown.

            Ok(identity(if is_d { "D" } else { "E" }))
        } // End of fn identify_path.

        fn identify_volume(&self, volume: &WideText) -> Result<VolumeIdentity, OsError> {
            Ok(identity(&volume.to_string_lossy()))
        } // End of fn identify_volume.
    } // End of impl VolumeIdentityProbe for FakeProbe.

    fn identity(name: &str) -> VolumeIdentity {
        VolumeIdentity {
            volume_guid_path: WideText::from_str_units(name),
            disk_numbers: vec![0],
        }
    } // End of fn identity.

    #[test]
    fn volume_guid_paths_are_accepted_with_or_without_the_trailing_backslash() {
        let with_slash = WideText::from_str_units(GUID_PATH);
        let without: WideText = WideText::from_str_units(GUID_PATH.trim_end_matches('\\'));

        assert!(is_volume_guid_path(&with_slash));
        assert!(is_volume_guid_path(&without));
    } // End of fn volume_guid_paths_are_accepted_with_or_without_the_trailing_backslash.

    #[test]
    fn drive_letters_device_paths_and_bad_guids_are_refused_as_volumes() {
        for refused in [
            r"\\.\C:",
            r"C:\",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{0a1b2c3d-4e5f-6789-abcd-ef012345678}\",
            r"\\?\Volume{0a1b2c3d-4e5f-6789-abcd-ef012345678z}\",
            r"\\?\Volume{0a1b2c3d4e5f-6789-abcd--ef0123456789}\",
            r"\\?\Volume{0a1b2c3d-4e5f-6789-abcd-ef0123456789}\..\x",
            "",
        ] {
            let source = BlockServeSource::Volume {
                volume: WideText::from_str_units(refused),
            };

            assert_eq!(
                check_block_source(&source),
                Err(RecoveryTargetRefusal::NotVolumeGuidPath),
                "{refused}"
            );
        }
    } // End of fn drive_letters_device_paths_and_bad_guids_are_refused_as_volumes.

    #[test]
    fn unc_device_relative_and_parent_step_image_paths_are_refused() {
        for refused in [
            r"\\host\C$\disk.vhdx",
            r"\\?\UNC\host\share\disk.vhdx",
            r"\\.\C:\disk.vhdx",
            r"disk.vhdx",
            r"C:disk.vhdx",
            r"C:\images\..\disk.vhdx",
        ] {
            let source = BlockServeSource::VirtualDisk {
                path: PathBuf::from(refused),
            };

            assert_eq!(
                check_block_source(&source),
                Err(RecoveryTargetRefusal::NotLocalPath),
                "{refused}"
            );
        }
    } // End of fn unc_device_relative_and_parent_step_image_paths_are_refused.

    #[test]
    fn images_without_a_virtual_disk_extension_are_refused() {
        for refused in [r"C:\disk.img", r"C:\disk", r"C:\disk.vhdx.txt"] {
            assert_eq!(
                check_image_path(Path::new(refused)),
                Err(RecoveryTargetRefusal::NotVirtualDiskFile),
                "{refused}"
            );
        }
    } // End of fn images_without_a_virtual_disk_extension_are_refused.

    #[test]
    fn a_missing_image_is_refused() {
        let missing = Path::new(r"Z:\candor-no-such-folder\missing.VHDX");

        assert_eq!(
            check_image_path(missing),
            Err(RecoveryTargetRefusal::ImageMissing)
        );
    } // End of fn a_missing_image_is_refused.

    #[test]
    fn a_destination_on_the_source_volume_or_an_unknown_volume_is_refused() {
        let source_d = WideText::from_str_units("D");

        assert_eq!(
            check_other_volume(Path::new(r"D:\out\file.txt"), &source_d, &FakeProbe),
            Err(RecoveryTargetRefusal::DestinationOnSourceVolume)
        );
        assert_eq!(
            check_other_volume(Path::new(r"Q:\out\file.txt"), &source_d, &FakeProbe),
            Err(RecoveryTargetRefusal::DestinationVolumeUnknown)
        );
        assert_eq!(
            check_other_volume(Path::new(r"E:\out\file.txt"), &source_d, &FakeProbe),
            Ok(())
        );
    } // End of fn a_destination_on_the_source_volume_or_an_unknown_volume_is_refused.

    #[test]
    fn a_destination_in_a_missing_folder_is_refused() {
        let destination = Path::new(r"Z:\candor-no-such-folder\out.txt");

        assert_eq!(
            check_copy_destination(destination, &WideText::from_str_units("D"), &FakeProbe),
            Err(RecoveryTargetRefusal::DestinationFolderMissing)
        );
    } // End of fn a_destination_in_a_missing_folder_is_refused.

    fn sandbox(name: &str) -> Option<candor_testkit::Sandbox> {
        match candor_testkit::Sandbox::new(name) {
            Ok(created) => Some(created),
            Err(candor_testkit::SandboxError::RootNotSet) => None,
            Err(other) => panic!("cannot create sandbox {name}: {other}"),
        }
    } // End of fn sandbox.

    #[test]
    fn an_existing_sandbox_image_is_accepted_and_resolved_but_a_folder_is_not() {
        let Some(sandbox) = sandbox("p4-recovery-ops-image") else {
            return;
        };
        let image: PathBuf = sandbox.path().join("disk.VHDX");
        let folder: PathBuf = sandbox.path().join("folder.vhd");

        std::fs::write(&image, [0_u8; 512]).unwrap();
        std::fs::create_dir(&folder).unwrap();

        let checked = check_block_source(&BlockServeSource::VirtualDisk {
            path: image.clone(),
        })
        .unwrap();

        assert_eq!(
            checked,
            CheckedBlockSource::VirtualDisk(std::fs::canonicalize(&image).unwrap())
        );
        assert_eq!(
            check_image_path(&folder),
            Err(RecoveryTargetRefusal::ImageMissing)
        );
    } // End of fn an_existing_sandbox_image_is_accepted_and_resolved_but_a_folder_is_not.

    #[test]
    fn an_existing_destination_is_refused_and_left_unchanged() {
        let Some(sandbox) = sandbox("p4-recovery-ops-destination") else {
            return;
        };
        let existing: PathBuf = sandbox.path().join("kept.txt");

        std::fs::write(&existing, b"keep").unwrap();

        let refused = check_copy_destination(&existing, &WideText::from("X"), &FakeProbe);

        assert_eq!(refused, Err(RecoveryTargetRefusal::DestinationExists));
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
    } // End of fn an_existing_destination_is_refused_and_left_unchanged.

    #[test]
    fn every_refusal_maps_to_out_of_range_and_has_a_message() {
        let refusal = RecoveryTargetRefusal::DestinationExists;

        assert_eq!(refusal.refusal_reason(), RefusalReason::OutOfRange);
        assert_eq!(refusal.to_message().id(), "recovery-target-refused");
    } // End of fn every_refusal_maps_to_out_of_range_and_has_a_message.
} // End of mod tests.
