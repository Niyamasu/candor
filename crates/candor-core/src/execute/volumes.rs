//! Free-space readings before and after a run, one per touched volume (spec rule 10).
//!
//! A volume is named by the root of the item's path (`D:\`, `\\host\share\`); verbatim and
//! plain spellings of one root are folded by [`ComparablePath`]. A volume mounted on a folder
//! is measured on the volume that holds the folder (see the module's caller notes).

use std::path::{Component, Path, PathBuf};

use candor_os::ToMessage;
use candor_os::{FreeSpace, FreeSpaceProbe, Limitation, LimitationSeverity, Message, OsError};

use super::measure::VolumeMeasurement;
use crate::cleaning::path_compare::ComparablePath;

/// The roots of every volume the given paths live on, each once, in first-seen order.
pub(crate) fn touched_volumes<'a>(paths: impl Iterator<Item = &'a Path>) -> Vec<PathBuf> {
    let mut roots: Vec<(ComparablePath, PathBuf)> = Vec::new();

    for path in paths {
        let Some(root) = volume_root(path) else {
            continue;
        }; // End of let-else root.
        let key = ComparablePath::new(&root);
        let is_new = !roots.iter().any(|(known, _)| *known == key);

        if is_new {
            roots.push((key, root));
        } // End of if is_new.
    } // End of for path.

    roots.into_iter().map(|(_, root)| root).collect()
} // End of fn touched_volumes.

/// The prefix and root of an absolute `path` (`D:\`), or `None` for a relative path.
pub(crate) fn volume_root(path: &Path) -> Option<PathBuf> {
    let root: PathBuf = path.components().take_while(is_root_part).collect();
    let is_absolute = root.has_root();

    is_absolute.then_some(root)
} // End of fn volume_root.

/// True for the prefix (`D:`, `\\host\share`) and root separator components.
fn is_root_part(component: &Component<'_>) -> bool {
    matches!(component, Component::Prefix(_) | Component::RootDir)
} // End of fn is_root_part.

/// Reads free space on every root before the first side effect.
///
/// # Errors
///
/// The first [`OsError`]: without a before reading the run does not start (rule 10).
pub(crate) fn measure_before(
    probe: &dyn FreeSpaceProbe,
    roots: &[PathBuf],
) -> Result<Vec<FreeSpace>, OsError> {
    roots.iter().map(|root| probe.free_space(root)).collect()
} // End of fn measure_before.

/// Reads free space again after the last side effect; a failed reading becomes a Limitation.
pub(crate) fn measure_after(
    probe: &dyn FreeSpaceProbe,
    roots: &[PathBuf],
    before: Vec<FreeSpace>,
) -> (Vec<VolumeMeasurement>, Vec<Limitation>) {
    let mut measurements: Vec<VolumeMeasurement> = Vec::with_capacity(before.len());
    let mut limitations: Vec<Limitation> = Vec::new();

    for (root, before_reading) in roots.iter().zip(before) {
        let after: Option<FreeSpace> = match probe.free_space(root) {
            Ok(reading) => Some(reading),
            Err(error) => {
                limitations.push(after_reading_limitation(root, &error));
                None
            }
        }; // End of match free_space.

        measurements.push(VolumeMeasurement {
            before: before_reading,
            after,
        });
    } // End of for root.

    (measurements, limitations)
} // End of fn measure_after.

/// The Limitation for a volume whose after reading failed.
fn after_reading_limitation(root: &Path, error: &OsError) -> Limitation {
    let what = Message::new("execute-limitation-after-free-space")
        .with_arg("volume", root.display().to_string());
    let why: Message = error.to_message();

    Limitation::new(what, why, LimitationSeverity::Partial)
} // End of fn after_reading_limitation.

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn verbatim_and_plain_roots_fold_into_one_volume() {
        let paths: Vec<PathBuf> = vec![
            PathBuf::from(r"D:\a\b.txt"),
            PathBuf::from(r"\\?\D:\c"),
            PathBuf::from(r"E:\x"),
            PathBuf::from(r"\\host\share\y"),
        ];
        let roots: Vec<PathBuf> = touched_volumes(paths.iter().map(PathBuf::as_path));

        assert_eq!(
            roots,
            vec![
                PathBuf::from(r"D:\"),
                PathBuf::from(r"E:\"),
                PathBuf::from(r"\\host\share\"),
            ]
        );
    } // End of fn verbatim_and_plain_roots_fold_into_one_volume.

    #[test]
    fn relative_paths_touch_no_volume() {
        let paths: Vec<PathBuf> = vec![PathBuf::from("relative/file")];

        assert!(touched_volumes(paths.iter().map(PathBuf::as_path)).is_empty());
    } // End of fn relative_paths_touch_no_volume.
} // End of mod tests.
