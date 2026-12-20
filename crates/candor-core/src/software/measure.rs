//! Measuring install locations and leftover folders with the area A scanner (read-only; links
//! and placeholders are never followed or hydrated).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use candor_os::{CancelToken, NullProgress, VolumeSource};

use super::SoftwareError;
use super::model::{MeasuredSize, UnmeasuredReason};
use crate::cleaning::path_compare::ComparablePath;
use crate::storage::RunControl;
use crate::storage::scan::{ScanOptions, ScanOutcome, ScanStatus, scan};
use crate::storage::tree::{Node, NodeFlags};

/// Walker threads per measured folder (folders are small; many are measured one after another).
const MEASURE_WORKERS: usize = 2;

/// Directories handed out at once per measured folder.
const MEASURE_QUEUE: usize = 64;

/// Measures folders once each, however many programs share them.
pub(crate) struct FolderMeasurer<'a> {
    /// The scanner's source.
    volume: &'a dyn VolumeSource,
    /// Stops the walks.
    cancel: &'a CancelToken,
    /// Results by folder, keyed by the comparable form (case and trailing separators do not
    /// make a second walk).
    cache: BTreeMap<ComparablePath, MeasuredSize>,
} // End of struct FolderMeasurer.

impl<'a> FolderMeasurer<'a> {
    /// A measurer reading through `volume`.
    pub(crate) fn new(volume: &'a dyn VolumeSource, cancel: &'a CancelToken) -> Self {
        Self {
            volume,
            cancel,
            cache: BTreeMap::new(),
        }
    } // End of fn new.

    /// The size of `folder` (cached).
    ///
    /// # Errors
    ///
    /// [`SoftwareError::Cancelled`] when the walk was cancelled, [`SoftwareError::Measure`]
    /// when the scanner failed.
    pub(crate) fn measure(&mut self, folder: Option<&Path>) -> Result<MeasuredSize, SoftwareError> {
        let Some(folder) = folder else {
            return Ok(unknown(UnmeasuredReason::NoLocation));
        }; // End of let-else folder.

        let key = ComparablePath::new(folder);

        if let Some(known) = self.cache.get(&key) {
            return Ok(*known);
        } // End of if let known.

        let measured: MeasuredSize = self.measure_now(folder, &key)?;

        self.cache.insert(key, measured);
        Ok(measured)
    } // End of fn measure.

    /// Scans `folder` once (`comparable` is its comparable form).
    fn measure_now(
        &self,
        folder: &Path,
        comparable: &ComparablePath,
    ) -> Result<MeasuredSize, SoftwareError> {
        'done: {
            let is_program_folder = is_program_folder(comparable);

            if !is_program_folder {
                break 'done Ok(unknown(UnmeasuredReason::NotAProgramFolder));
            } // End of if not is_program_folder.

            let options = ScanOptions {
                workers: MEASURE_WORKERS,
                queue_capacity: MEASURE_QUEUE,
            };
            let progress = NullProgress;
            let control = RunControl::new(self.cancel, &progress);
            let roots: [PathBuf; 1] = [folder.to_path_buf()];
            let outcome: ScanOutcome = scan(self.volume, &roots, &options, control)
                .map_err(|error| SoftwareError::Measure(Box::new(error)))?;
            let is_cancelled = outcome.status == ScanStatus::Cancelled;

            if is_cancelled {
                break 'done Err(SoftwareError::Cancelled);
            } // End of if is_cancelled.

            Ok(size_of_outcome(&outcome))
        } // End of block 'done.
    } // End of fn measure_now.
} // End of impl FolderMeasurer.

/// Folders directly under a volume root that hold many programs' or the system's files.
const SHARED_TOP_FOLDERS: [&str; 5] = [
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "windows",
];

/// Second-level shared folders (parent, child), lowercase.
const SHARED_SECOND_FOLDERS: [(&str, &str); 5] = [
    ("program files", "common files"),
    ("program files (x86)", "common files"),
    ("program files", "windowsapps"),
    ("programdata", "microsoft"),
    ("users", "public"),
];

/// The folders inside a profile's `AppData`, shared by every program.
const APPDATA_FOLDERS: [&str; 3] = ["local", "locallow", "roaming"];

/// True when `folder` can stand for one program: an absolute, non-device path that is not a
/// volume root, nothing under `Windows`, and not a shared folder (Program Files itself, Common
/// Files, ProgramData, a profile, its AppData folders), which would measure other programs'
/// files too.
pub(crate) fn is_program_folder(folder: &ComparablePath) -> bool {
    let is_placeable = !folder.is_volume_root() && !folder.is_relative() && !folder.is_device();

    is_placeable && !is_shared_folder(folder.parts())
} // End of fn is_program_folder.

/// True for a shared or system folder given by its lowercase components after the root.
fn is_shared_folder(parts: &[String]) -> bool {
    match parts {
        [first, ..] if is_windows_folder(first) => true,
        [only] => SHARED_TOP_FOLDERS.contains(&only.as_str()),
        [first, second] => is_shared_second(first, second),
        [users, _, appdata] => is_profile_appdata(users, appdata),
        [users, _, appdata, kind] => {
            is_profile_appdata(users, appdata) && APPDATA_FOLDERS.contains(&kind.as_str())
        }
        _ => false,
    } // End of match parts.
} // End of fn is_shared_folder.

/// True for the `Windows` folder.
fn is_windows_folder(name: &str) -> bool {
    name == "windows"
} // End of fn is_windows_folder.

/// True for a shared second-level folder, or any profile folder (`Users\<name>`).
fn is_shared_second(first: &str, second: &str) -> bool {
    let is_profile = first == "users";
    let is_listed = SHARED_SECOND_FOLDERS.contains(&(first, second));

    is_profile || is_listed
} // End of fn is_shared_second.

/// True for `Users\<name>\AppData`.
fn is_profile_appdata(users: &str, appdata: &str) -> bool {
    users == "users" && appdata == "appdata"
} // End of fn is_profile_appdata.

/// The root folder's totals, or Unknown when the root could not be read.
fn size_of_outcome(outcome: &ScanOutcome) -> MeasuredSize {
    let root: Option<&Node> = outcome
        .tree
        .roots()
        .first()
        .and_then(|id| outcome.tree.node(*id));

    match root {
        None => unknown(UnmeasuredReason::Unreadable),
        Some(node) => {
            let is_incomplete = node.flags().contains(NodeFlags::SIZE_INCOMPLETE)
                || node.flags().contains(NodeFlags::HAS_ISSUE);
            let is_complete = outcome.status == ScanStatus::Completed && !is_incomplete;

            MeasuredSize::Measured {
                logical_bytes: node.logical_size(),
                allocated_bytes: node.allocated_size(),
                complete: is_complete,
            }
        }
    } // End of match root.
} // End of fn size_of_outcome.

/// An unknown size for `reason`.
fn unknown(reason: UnmeasuredReason) -> MeasuredSize {
    MeasuredSize::Unknown { reason }
} // End of fn unknown.

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(text: &str) -> ComparablePath {
        ComparablePath::new(Path::new(text))
    } // End of fn folder.

    #[test]
    fn a_program_folder_is_measured() {
        for text in [
            r"C:\Program Files\Vendor\App",
            r"D:\Tools\App\",
            r"C:\Users\me\AppData\Local\Programs\App",
            r"C:\ProgramData\Vendor",
        ] {
            assert!(is_program_folder(&folder(text)), "{text}");
        } // End of for text.
    } // End of fn a_program_folder_is_measured.

    #[test]
    fn shared_and_system_folders_are_never_measured() {
        for text in [
            r"C:\",
            r"C:\Windows",
            r"C:\WINDOWS\System32\drivers",
            r"C:\Program Files",
            r"c:\program files (x86)\",
            r"C:\Program Files\Common Files",
            r"C:\ProgramData",
            r"C:\ProgramData\Microsoft",
            r"C:\Users",
            r"C:\Users\me",
            r"C:\Users\me\AppData",
            r"C:\Users\me\AppData\Roaming",
            r"\\.\PhysicalDrive0",
            r"relative\App",
        ] {
            assert!(!is_program_folder(&folder(text)), "{text}");
        } // End of for text.
    } // End of fn shared_and_system_folders_are_never_measured.
} // End of mod tests.
