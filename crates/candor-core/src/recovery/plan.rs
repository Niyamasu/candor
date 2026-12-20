//! The recovery plan and its confirmation: the user confirms a list (path, size, condition,
//! verification, destination) by its hash before anything is written (spec rule 2, part H.2.7).
//!
//! The plan hash is the SHA-256 of the plan's canonical JSON, computed the same way as the
//! cleanup plan hash ([`crate::cleaning::hash`]): `serde_json` with sorted keys, no whitespace
//! and lossless paths. Any change to any item changes the hash, so what is restored is exactly
//! what the user confirmed.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use candor_fs_parsers::carve::CarveFormat;
use candor_os::{FileTime, WideText};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cleaning::PlanHash;
use crate::recovery::error::RecoveryError;
use crate::recovery::model::{
    CandidateData, CandidateId, Condition, PathState, RecoveryCandidate, RecoverySource,
    Verification,
};

/// A recovery plan's id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecoveryPlanId(pub String);

/// The size and last-write time of an image file when its plan was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageStamp {
    /// The file size in bytes.
    pub size: u64,
    /// The last-write time.
    pub last_write: FileTime,
} // End of struct ImageStamp.

/// What a plan reads from, part of the hashed plan: a restore whose source no longer matches
/// (an edited plan file, another image, an image changed since the scan) is refused, because
/// the stored extents would then read another file's bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceBinding {
    /// The source's key: the canonical image path, the volume GUID path, or the drive root of a
    /// Recycle Bin (exact UTF-16).
    pub key: WideText,
    /// The image file's stamp; `None` for a volume or a Recycle Bin.
    pub image: Option<ImageStamp>,
} // End of struct SourceBinding.

impl SourceBinding {
    /// Refuses a restore whose current source differs from the one the plan was made from.
    ///
    /// # Errors
    ///
    /// [`RecoveryError::SourceChanged`] when the key or the image stamp differs.
    pub fn check_matches(&self, current: &Self) -> Result<(), RecoveryError> {
        let is_same_source = self == current;

        if is_same_source {
            Ok(())
        } else {
            Err(RecoveryError::SourceChanged)
        } // End of if is_same_source.
    } // End of fn check_matches.
} // End of impl SourceBinding.

/// Where a plan comes from and where it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanTarget {
    /// The plan id.
    pub id: RecoveryPlanId,
    /// The source the plan reads from (hashed with the plan).
    pub source: SourceBinding,
    /// The source as shown to the user (a volume, an image file or "Recycle Bin").
    pub source_label: WideText,
    /// The folder every recovered file is written under (on another volume and disk).
    pub destination_folder: PathBuf,
} // End of struct PlanTarget.

/// One file the user can confirm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPlanItem {
    /// The candidate.
    pub candidate: CandidateId,
    /// Where the candidate was found.
    pub source: RecoverySource,
    /// The path shown to the user: the recovered path, else the name, else `#<id>`.
    pub display_path: WideText,
    /// The size in bytes.
    pub size: u64,
    /// The condition found by the scan.
    pub condition: Condition,
    /// The structure check result.
    pub verification: Verification,
    /// How the content is read.
    pub data: CandidateData,
    /// The planned destination path (a collision gets a ` (2)`, ` (3)` ... suffix at restore).
    #[serde(with = "crate::cleaning::wide_path")]
    pub destination: PathBuf,
} // End of struct RecoveryPlanItem.

impl RecoveryPlanItem {
    /// True when the item is restored without being named: Intact content whose structure
    /// check did not fail. Partly overwritten, unrecoverable or structure-damaged items would
    /// write zeroes or another file's bytes under this name, so the user must name them.
    #[must_use]
    pub fn is_preselected(&self) -> bool {
        let is_intact = matches!(self.condition, Condition::Intact);
        let is_damaged = matches!(self.verification, Verification::StructureInvalid { .. });

        is_intact && !is_damaged
    } // End of fn is_preselected.
} // End of impl RecoveryPlanItem.

/// The list the user confirms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPlan {
    /// The plan id.
    pub id: RecoveryPlanId,
    /// The source the plan reads from; part of the hash.
    pub source: SourceBinding,
    /// The source as shown to the user.
    pub source_label: WideText,
    /// The destination folder.
    #[serde(with = "crate::cleaning::wide_path")]
    pub destination_folder: PathBuf,
    /// Every restorable candidate, in scan order.
    pub items: Vec<RecoveryPlanItem>,
} // End of struct RecoveryPlan.

impl RecoveryPlan {
    /// Builds the plan for `candidates`; candidates with no readable data are left out (the
    /// scan result still lists them with their reason).
    #[must_use]
    pub fn build(target: PlanTarget, candidates: &[RecoveryCandidate]) -> Self {
        let items: Vec<RecoveryPlanItem> = candidates
            .iter()
            .filter(|candidate| is_restorable(candidate))
            .map(|candidate| plan_item(&target.destination_folder, candidate))
            .collect();

        Self {
            id: target.id,
            source: target.source,
            source_label: target.source_label,
            destination_folder: target.destination_folder,
            items,
        }
    } // End of fn build.

    /// The items selected when the user names none: only [`RecoveryPlanItem::is_preselected`]
    /// ones (Review items are never pre-selected).
    #[must_use]
    pub fn default_selection(&self) -> Vec<CandidateId> {
        self.items
            .iter()
            .filter(|item| item.is_preselected())
            .map(|item| item.candidate)
            .collect()
    } // End of fn default_selection.

    /// The item of `candidate`, if the plan holds it.
    #[must_use]
    pub fn item(&self, candidate: CandidateId) -> Option<&RecoveryPlanItem> {
        self.items.iter().find(|item| item.candidate == candidate)
    } // End of fn item.
} // End of impl RecoveryPlan.

/// True when the candidate has data a restore can read.
fn is_restorable(candidate: &RecoveryCandidate) -> bool {
    !matches!(candidate.data, CandidateData::Unreadable)
} // End of fn is_restorable.

/// Maps one candidate to its plan line.
fn plan_item(destination_folder: &Path, candidate: &RecoveryCandidate) -> RecoveryPlanItem {
    let relative: PathBuf = relative_destination(candidate);
    let destination: PathBuf = destination_folder.join(relative);
    let display_path: WideText = display_path(candidate);

    RecoveryPlanItem {
        candidate: candidate.id,
        source: candidate.source,
        display_path,
        size: candidate.size,
        condition: candidate.condition,
        verification: candidate.verification,
        data: candidate.data.clone(),
        destination,
    }
} // End of fn plan_item.

/// The path shown to the user.
fn display_path(candidate: &RecoveryCandidate) -> WideText {
    let fallback = || WideText::from_str_units(&format!("#{}", candidate.id.0));

    candidate
        .path
        .clone()
        .or_else(|| candidate.name.clone())
        .unwrap_or_else(fallback)
} // End of fn display_path.

/// The destination below the folder: the full recovered path when known, else the name, else
/// `recovered-<id>` with the carved format's extension. Every component is sanitized, so no
/// component can climb out of the folder or name a device.
#[must_use]
pub fn relative_destination(candidate: &RecoveryCandidate) -> PathBuf {
    let has_full_path = candidate.path_state == PathState::Full;
    let from_path: Vec<Vec<u16>> = if has_full_path {
        candidate
            .path
            .as_ref()
            .map(|path| path_components(path.units()))
            .unwrap_or_default()
    } else {
        Vec::new()
    }; // End of if has_full_path.
    let from_name: Vec<Vec<u16>> = candidate
        .name
        .as_ref()
        .map(|name| path_components(name.units()))
        .unwrap_or_default();
    let components: Vec<Vec<u16>> = [from_path, from_name]
        .into_iter()
        .find(|components| !components.is_empty())
        .unwrap_or_else(|| vec![fallback_name(candidate)]);

    components
        .into_iter()
        .map(|units| WideText::from_units(units).to_os_string())
        .collect()
} // End of fn relative_destination.

/// The sanitized components of a path, without the drive, empty, `.` and `..` components.
fn path_components(units: &[u16]) -> Vec<Vec<u16>> {
    units
        .split(|unit| is_separator(*unit))
        .filter(|component| is_kept_component(component))
        .map(sanitize_component)
        .collect()
} // End of fn path_components.

/// True for `\` and `/`.
fn is_separator(unit: u16) -> bool {
    unit == u16::from(b'\\') || unit == u16::from(b'/')
} // End of fn is_separator.

/// False for empty, `.`, `..` and drive (`C:`) components.
fn is_kept_component(component: &[u16]) -> bool {
    let dot: u16 = u16::from(b'.');
    let is_empty = component.is_empty();
    let is_dots = component.iter().all(|unit| *unit == dot);
    let is_drive = component.contains(&u16::from(b':'));

    !(is_empty || is_dots || is_drive)
} // End of fn is_kept_component.

/// Replaces characters Windows refuses in names, protects a trailing dot or space and prefixes
/// reserved device names with `_`.
fn sanitize_component(component: &[u16]) -> Vec<u16> {
    let mut units: Vec<u16> = component.iter().map(|unit| safe_unit(*unit)).collect();
    let ends_badly = units
        .last()
        .is_some_and(|unit| *unit == u16::from(b'.') || *unit == u16::from(b' '));

    if ends_badly {
        units.push(u16::from(b'_'));
    } // End of if ends_badly.

    let is_device = is_reserved_device_name(&units);

    if is_device {
        units.insert(0, u16::from(b'_'));
    } // End of if is_device.

    units
} // End of fn sanitize_component.

/// The unit itself, or `_` for a control character or one of `<>:"/\|?*`.
fn safe_unit(unit: u16) -> u16 {
    const FORBIDDEN: &[u8] = b"<>:\"/\\|?*";
    let is_control = unit < 0x20;
    let is_forbidden = u8::try_from(unit).is_ok_and(|byte| FORBIDDEN.contains(&byte));

    if is_control || is_forbidden {
        u16::from(b'_')
    } else {
        unit
    } // End of if is_control.
} // End of fn safe_unit.

/// True for CON, PRN, AUX, NUL, COM1-9 and LPT1-9, with or without an extension.
fn is_reserved_device_name(units: &[u16]) -> bool {
    let stem: &[u16] = units
        .split(|unit| *unit == u16::from(b'.'))
        .next()
        .unwrap_or_default();
    let upper: String = String::from_utf16_lossy(stem)
        .trim_end()
        .to_ascii_uppercase();
    let is_fixed = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL");
    let is_numbered = is_numbered_device(&upper);

    is_fixed || is_numbered
} // End of fn is_reserved_device_name.

/// True for `COM1`-`COM9` and `LPT1`-`LPT9`.
fn is_numbered_device(upper: &str) -> bool {
    let prefix: Option<&str> = upper.get(..3);
    let digit: Option<char> = upper.get(3..).and_then(|rest| {
        let mut chars = rest.chars();
        let first: Option<char> = chars.next();
        let is_single = chars.next().is_none();

        first.filter(|_| is_single)
    });
    let is_device_prefix = matches!(prefix, Some("COM" | "LPT"));
    let is_digit = digit.is_some_and(|character| ('1'..='9').contains(&character));

    is_device_prefix && is_digit
} // End of fn is_numbered_device.

/// `recovered-<id>` plus the carved format's extension.
fn fallback_name(candidate: &RecoveryCandidate) -> Vec<u16> {
    let extension: &str = match candidate.source {
        RecoverySource::Carved { format } => carve_extension(format),
        RecoverySource::RecycleBin
        | RecoverySource::ShadowCopy
        | RecoverySource::FileSystemEntry { .. } => "",
    }; // End of match source.
    let name: String = format!("recovered-{}{extension}", candidate.id.0);

    name.encode_utf16().collect()
} // End of fn fallback_name.

/// The usual extension of a carved format.
fn carve_extension(format: CarveFormat) -> &'static str {
    match format {
        CarveFormat::Jpeg => ".jpg",
        CarveFormat::Png => ".png",
        CarveFormat::Zip => ".zip",
        CarveFormat::Pdf => ".pdf",
        CarveFormat::Mp4 => ".mp4",
    } // End of match format.
} // End of fn carve_extension.

/// Hashes `plan`: SHA-256 of its canonical JSON.
///
/// # Errors
///
/// [`RecoveryError::PlanEncode`] when the plan cannot be encoded.
pub fn recovery_plan_hash(plan: &RecoveryPlan) -> Result<PlanHash, RecoveryError> {
    let value: serde_json::Value =
        serde_json::to_value(plan).map_err(RecoveryError::plan_encode)?;
    let canonical: Vec<u8> = serde_json::to_vec(&value).map_err(RecoveryError::plan_encode)?;
    let digest: [u8; 32] = Sha256::digest(&canonical).into();

    Ok(PlanHash(digest))
} // End of fn recovery_plan_hash.

/// A plan the user confirmed by its hash, with the candidates they selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedRecoveryPlan {
    plan: RecoveryPlan,
    hash: PlanHash,
    selected: BTreeSet<CandidateId>,
} // End of struct ConfirmedRecoveryPlan.

impl ConfirmedRecoveryPlan {
    /// Confirms `plan` when `presented` equals its recomputed hash and every selected id is in
    /// the plan.
    ///
    /// # Errors
    ///
    /// [`RecoveryError::PlanHashMismatch`] when the plan changed,
    /// [`RecoveryError::NothingConfirmed`] for an empty selection,
    /// [`RecoveryError::UnknownCandidate`] for an id not in the plan, and
    /// [`RecoveryError::PlanEncode`] when the plan cannot be hashed.
    pub fn confirm(
        plan: RecoveryPlan,
        presented: &PlanHash,
        selected: &[CandidateId],
    ) -> Result<Self, RecoveryError> {
        let actual: PlanHash = recovery_plan_hash(&plan)?;
        let is_same_plan = actual == *presented;

        if !is_same_plan {
            return Err(RecoveryError::PlanHashMismatch);
        } // End of if not is_same_plan.

        let selected: BTreeSet<CandidateId> = check_selection(&plan, selected)?;

        Ok(Self {
            plan,
            hash: actual,
            selected,
        })
    } // End of fn confirm.

    /// The confirmed plan.
    #[must_use]
    pub fn plan(&self) -> &RecoveryPlan {
        &self.plan
    } // End of fn plan.

    /// The confirmed hash.
    #[must_use]
    pub fn hash(&self) -> PlanHash {
        self.hash
    } // End of fn hash.

    /// The selected items, in plan order.
    pub fn selected_items(&self) -> impl Iterator<Item = &RecoveryPlanItem> {
        self.plan
            .items
            .iter()
            .filter(|item| self.selected.contains(&item.candidate))
    } // End of fn selected_items.
} // End of impl ConfirmedRecoveryPlan.

/// Refuses an empty selection or an id not in the plan.
fn check_selection(
    plan: &RecoveryPlan,
    selected: &[CandidateId],
) -> Result<BTreeSet<CandidateId>, RecoveryError> {
    let is_empty = selected.is_empty();

    if is_empty {
        return Err(RecoveryError::NothingConfirmed);
    } // End of if is_empty.

    let known: BTreeSet<CandidateId> = plan.items.iter().map(|item| item.candidate).collect();
    let unknown: Option<&CandidateId> = selected.iter().find(|id| !known.contains(id));

    if let Some(id) = unknown {
        return Err(RecoveryError::UnknownCandidate(id.0));
    } // End of if let unknown.

    Ok(selected.iter().copied().collect())
} // End of fn check_selection.

/// Appends ` (n)` before the extension of `path`'s file name, losslessly.
#[must_use]
pub fn with_collision_suffix(path: &Path, number: u32) -> PathBuf {
    let stem: OsString = path.file_stem().map(OsString::from).unwrap_or_default();
    let mut name: OsString = stem;

    name.push(format!(" ({number})"));

    if let Some(extension) = path.extension() {
        name.push(".");
        name.push(extension);
    } // End of if let extension.

    path.with_file_name(name)
} // End of fn with_collision_suffix.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::model::{RecoveredTimes, UnrecoverableReason};

    fn candidate(id: u32, path: Option<&str>, name: Option<&str>) -> RecoveryCandidate {
        RecoveryCandidate {
            id: CandidateId(id),
            source: RecoverySource::RecycleBin,
            name: name.map(WideText::from_str_units),
            path: path.map(WideText::from_str_units),
            path_state: if path.is_some() {
                PathState::Full
            } else {
                PathState::Unknown
            },
            size: 10,
            times: RecoveredTimes::default(),
            name_times: None,
            data: CandidateData::Resident { bytes: vec![1; 10] },
            condition: Condition::Intact,
            verification: Verification::NotCheckable,
            notes: Vec::new(),
        }
    }

    #[test]
    fn full_path_drops_drive_and_traversal() {
        let item = candidate(1, Some(r"C:\Users\..\a\.\b.txt"), Some("b.txt"));

        assert_eq!(
            relative_destination(&item),
            PathBuf::from("Users").join("a").join("b.txt")
        );
    }

    #[test]
    fn device_names_and_forbidden_characters_are_neutralized() {
        let item = candidate(1, None, Some("con.txt"));
        let odd = candidate(2, None, Some("a<b>?. "));

        assert_eq!(relative_destination(&item), PathBuf::from("_con.txt"));
        assert_eq!(relative_destination(&odd), PathBuf::from("a_b__. _"));
    }

    #[test]
    fn carved_candidates_get_a_numbered_name_with_extension() {
        let mut item = candidate(7, None, None);
        item.source = RecoverySource::Carved {
            format: CarveFormat::Png,
        };

        assert_eq!(
            relative_destination(&item),
            PathBuf::from("recovered-7.png")
        );
    }

    #[test]
    fn unreadable_candidates_are_left_out_of_the_plan() {
        let mut orphan = candidate(2, Some(r"C:\x.txt"), Some("x.txt"));
        orphan.data = CandidateData::Unreadable;
        orphan.condition = Condition::Unrecoverable {
            reason: UnrecoverableReason::NoRunlist,
        };
        let target = PlanTarget {
            id: RecoveryPlanId("p".to_owned()),
            source: SourceBinding {
                key: WideText::from_str_units("D:\\"),
                image: None,
            },
            source_label: WideText::from_str_units("D:"),
            destination_folder: PathBuf::from("E:\\out"),
        };

        let plan = RecoveryPlan::build(target, &[candidate(1, None, Some("a")), orphan]);

        assert_eq!(plan.items.len(), 1);
        assert!(plan.item(CandidateId(2)).is_none());
    }

    #[test]
    fn only_intact_items_with_no_damaged_structure_are_preselected() {
        let mut trimmed = candidate(2, None, Some("t"));
        trimmed.condition = Condition::Unrecoverable {
            reason: UnrecoverableReason::LikelyTrimmed,
        };
        let mut damaged = candidate(3, None, Some("d"));
        damaged.verification = Verification::StructureInvalid { offset: 8 };
        let mut valid = candidate(4, None, Some("v"));
        valid.verification = Verification::StructureValid;
        let target = PlanTarget {
            id: RecoveryPlanId("p".to_owned()),
            source: SourceBinding {
                key: WideText::from_str_units("D:\\"),
                image: None,
            },
            source_label: WideText::from_str_units("D:"),
            destination_folder: PathBuf::from("E:\\out"),
        };
        let candidates = [candidate(1, None, Some("a")), trimmed, damaged, valid];

        let plan = RecoveryPlan::build(target, &candidates);

        assert_eq!(plan.items.len(), 4, "every readable item stays in the plan");
        assert_eq!(
            plan.default_selection(),
            vec![CandidateId(1), CandidateId(4)],
            "trimmed and damaged items are never pre-selected"
        );
    }

    #[test]
    fn the_same_source_passes_the_binding_check() {
        let binding = image_binding("D:\\images\\card.img", 4096);

        assert!(binding.check_matches(&binding.clone()).is_ok());
    }

    #[test]
    fn another_image_or_a_changed_image_is_refused() {
        let binding = image_binding("D:\\images\\card.img", 4096);
        let other_path = image_binding("D:\\images\\other.img", 4096);
        let resized = image_binding("D:\\images\\card.img", 8192);

        assert!(matches!(
            binding.check_matches(&other_path),
            Err(RecoveryError::SourceChanged)
        ));
        assert!(matches!(
            binding.check_matches(&resized),
            Err(RecoveryError::SourceChanged)
        ));
    }

    #[test]
    fn editing_the_source_changes_the_plan_hash() {
        let build = |key: &str| {
            let target = PlanTarget {
                id: RecoveryPlanId("p".to_owned()),
                source: image_binding(key, 4096),
                source_label: WideText::from_str_units("card.img"),
                destination_folder: PathBuf::from("E:\\out"),
            };

            RecoveryPlan::build(target, &[candidate(1, None, Some("a"))])
        };
        let original = recovery_plan_hash(&build("D:\\card.img")).unwrap();
        let edited = build("D:\\other.img");

        assert!(matches!(
            ConfirmedRecoveryPlan::confirm(edited, &original, &[CandidateId(1)]),
            Err(RecoveryError::PlanHashMismatch)
        ));
    }

    fn image_binding(path: &str, size: u64) -> SourceBinding {
        SourceBinding {
            key: WideText::from_str_units(path),
            image: Some(ImageStamp {
                size,
                last_write: FileTime(133_000_000_000_000_000),
            }),
        }
    }

    #[test]
    fn collision_suffix_goes_before_the_extension() {
        let path = Path::new("out").join("report.docx");
        let bare = Path::new("out").join(".profile");

        assert_eq!(
            with_collision_suffix(&path, 2),
            Path::new("out").join("report (2).docx")
        );
        assert_eq!(
            with_collision_suffix(&bare, 3),
            Path::new("out").join(".profile (3)")
        );
    }
}
