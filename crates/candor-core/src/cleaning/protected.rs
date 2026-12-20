//! The protected-path policy: a fixed, built-in list the user cannot shrink.
//!
//! Checked on the final, fully resolved path right before each file action, by the executor and
//! again by `candor-elevated`. Only `OsMechanism` actions reach these areas. A rule root inside
//! the list is refused when the rule file loads, unless it names an allowed cache folder.

use std::path::{Path, PathBuf};

use candor_os::{KnownFolder, KnownFolders, Message, ToMessage};
use candor_rules::validate::ALLOWED_CACHE_FOLDERS;
use serde::{Deserialize, Serialize};

use super::error::PlanError;
use super::path_compare::ComparablePath;
use super::roots::{join_suffix, known_folder_of};

/// Why a path is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProtectedArea {
    /// `%SystemRoot%` and everything below it (`WinSxS` included).
    Windows,
    /// `%ProgramFiles%` or `%ProgramFiles(x86)%`.
    ProgramFiles,
    /// `%ProgramData%`, except the allowed cache folders.
    ProgramData,
    /// A volume or share root itself.
    VolumeRoot,
    /// `System Volume Information` on any volume.
    SystemVolumeInformation,
    /// `$Recycle.Bin` on any volume (the Recycle Bin is emptied only through the OS API).
    RecycleBin,
    /// `pagefile.sys`, `hiberfil.sys` or `swapfile.sys` at a volume root.
    SystemFile,
    /// Another user's profile.
    OtherUserProfile,
    /// A device-namespace, volume-GUID or relative path, which no policy can place.
    UnplaceablePath,
} // End of enum ProtectedArea.

impl ToMessage for ProtectedArea {
    fn to_message(&self) -> Message {
        let id: &'static str = match self {
            Self::Windows => "plan-protected-windows",
            Self::ProgramFiles => "plan-protected-program-files",
            Self::ProgramData => "plan-protected-program-data",
            Self::VolumeRoot => "plan-protected-volume-root",
            Self::SystemVolumeInformation => "plan-protected-system-volume-information",
            Self::RecycleBin => "plan-protected-recycle-bin",
            Self::SystemFile => "plan-protected-system-file",
            Self::OtherUserProfile => "plan-protected-other-user-profile",
            Self::UnplaceablePath => "plan-protected-unplaceable-path",
        }; // End of match self.

        Message::new(id)
    } // End of fn to_message.
} // End of impl ToMessage for ProtectedArea.

/// File names protected at any volume root.
const ROOT_SYSTEM_FILES: [&str; 3] = ["pagefile.sys", "hiberfil.sys", "swapfile.sys"];

/// The resolved policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedPaths {
    areas: Vec<(ComparablePath, ProtectedArea)>,
    allowed: Vec<ComparablePath>,
    profiles_root: ComparablePath,
    current_profile: ComparablePath,
} // End of struct ProtectedPaths.

impl ProtectedPaths {
    /// Resolves the policy from the known folders.
    ///
    /// # Errors
    ///
    /// [`PlanError::Os`] when a known folder cannot be resolved (the policy never runs with a
    /// gap).
    pub fn from_known_folders(folders: &dyn KnownFolders) -> Result<Self, PlanError> {
        let area_folders: [(KnownFolder, ProtectedArea); 4] = [
            (KnownFolder::Windows, ProtectedArea::Windows),
            (KnownFolder::ProgramFiles, ProtectedArea::ProgramFiles),
            (KnownFolder::ProgramFilesX86, ProtectedArea::ProgramFiles),
            (KnownFolder::ProgramData, ProtectedArea::ProgramData),
        ];
        let mut areas: Vec<(ComparablePath, ProtectedArea)> = Vec::with_capacity(4);

        for (folder, area) in area_folders {
            let path: PathBuf = folders.path(folder)?;

            areas.push((ComparablePath::new(&path), area));
        } // End of for area_folders.

        let profiles_root: PathBuf = folders.path(KnownFolder::UserProfiles)?;
        let current_profile: PathBuf = folders.path(KnownFolder::Profile)?;

        Ok(Self {
            areas,
            allowed: Vec::new(),
            profiles_root: ComparablePath::new(&profiles_root),
            current_profile: ComparablePath::new(&current_profile),
        })
    } // End of fn from_known_folders.

    /// Allows one cache folder a rule names under a protected area (for example under
    /// `%ProgramData%`); everything else there stays protected.
    #[must_use]
    pub fn with_allowed_cache_folder(mut self, folder: &Path) -> Self {
        self.allowed.push(ComparablePath::new(folder));
        self
    } // End of fn with_allowed_cache_folder.

    /// The cleaning policy every front end uses: the OS folders of
    /// [`ProtectedPaths::from_known_folders`] plus each cache folder the rule schema allows
    /// under them (`ALLOWED_CACHE_FOLDERS`). A cache folder that cannot be resolved only means
    /// its exception is not added: stricter, never looser.
    ///
    /// # Errors
    ///
    /// [`PlanError::Os`] when a protected known folder cannot be resolved.
    pub fn for_cleaning(folders: &dyn KnownFolders) -> Result<Self, PlanError> {
        let mut protected: Self = Self::from_known_folders(folders)?;

        for allowed in ALLOWED_CACHE_FOLDERS {
            let known: KnownFolder = known_folder_of(allowed.folder);

            if let Ok(base) = folders.path(known) {
                let folder: PathBuf = join_suffix(&base, allowed.suffix);

                protected = protected.with_allowed_cache_folder(&folder);
            } // End of if let base.
        } // End of for allowed.

        Ok(protected)
    } // End of fn for_cleaning.

    /// Checks `final_path` (resolved by handle); a pure function of the path, so the planner,
    /// the executor and `candor-elevated` can each re-check right before acting.
    ///
    /// Every spelling of one location gives one answer: verbatim (`\\?\`), device (`\\.\`,
    /// always refused), administrative-share (`\\host\c$`), trailing-separator, trailing-dot
    /// and `..` forms are folded first (see [`super::path_compare`]).
    ///
    /// # Errors
    ///
    /// The [`ProtectedArea`] the path falls in.
    pub fn check(&self, final_path: &Path) -> Result<(), ProtectedArea> {
        let candidate = ComparablePath::new(final_path);
        let is_unplaceable = candidate.is_device() || candidate.is_relative();
        let is_allowed = self
            .allowed
            .iter()
            .any(|folder| candidate.is_within(folder));

        if is_unplaceable {
            return Err(ProtectedArea::UnplaceablePath);
        } // End of if is_unplaceable.

        if let Some(area) = volume_level_area(&candidate) {
            return Err(area);
        } // End of if volume-level area.

        if is_allowed {
            return Ok(());
        } // End of if is_allowed.

        if let Some((_, area)) = self
            .areas
            .iter()
            .find(|(root, _)| candidate.is_within(root))
        {
            return Err(*area);
        } // End of if inside an area.

        let is_other_profile =
            candidate.is_within(&self.profiles_root) && !candidate.is_within(&self.current_profile);

        if is_other_profile {
            Err(ProtectedArea::OtherUserProfile)
        } else {
            Ok(())
        } // End of if is_other_profile.
    } // End of fn check.
} // End of impl ProtectedPaths.

/// The areas that exist on every volume: the root itself, its system folders and files.
fn volume_level_area(candidate: &ComparablePath) -> Option<ProtectedArea> {
    let first: Option<&str> = candidate.parts().first().map(String::as_str);
    let is_root_file = candidate.parts().len() == 1;

    match first {
        None => Some(ProtectedArea::VolumeRoot),
        Some("system volume information") => Some(ProtectedArea::SystemVolumeInformation),
        Some("$recycle.bin") => Some(ProtectedArea::RecycleBin),
        Some(name) if is_root_file && ROOT_SYSTEM_FILES.contains(&name) => {
            Some(ProtectedArea::SystemFile)
        }
        Some(_) => None,
    } // End of match first.
} // End of fn volume_level_area.
