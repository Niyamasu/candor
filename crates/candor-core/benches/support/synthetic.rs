//! A synthetic [`VolumeSource`] that generates a tree of any size from the path alone.
//!
//! Nothing is stored: each listing is computed from the folder's position, so the fake's own
//! memory stays near zero and a budget run measures Candor's scan, not the fake. The tree is
//! a full `FANOUT`-ary folder tree of a chosen depth with the same number of files in every
//! leaf folder; file sizes, extensions and keys are deterministic.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use candor_os::{
    CancelToken, DirListing, EntryMetadata, FileId, FileKey, OsError, OsErrorKind, OsOperation,
    OsTarget, VolumeInfo, VolumeSerial, VolumeSource,
};
use candor_testkit::fakes::volume::{dir_entry, file_entry};

/// Sub-folders in every non-leaf folder.
const FANOUT: u64 = 10;
/// The fewest files wanted in one leaf folder when choosing the depth.
const MIN_FILES_PER_LEAF: u64 = 100;
/// The serial of the synthetic volume.
const SERIAL: u64 = 0x00C0_FFEE;
/// File extensions cycled through, so type totals have several groups.
const EXTENSIONS: [&str; 6] = ["txt", "jpg", "dll", "log", "bin", "mp4"];
/// How many extensions are cycled through.
const EXTENSION_COUNT: u64 = 6;
/// The prime that spreads file sizes.
const SIZE_STEP: u64 = 4_099;
/// The largest synthetic file size.
const SIZE_LIMIT: u64 = 1_048_576;

/// The shape of a synthetic tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// Folder levels below the root (leaf folders sit at this depth).
    pub depth: u32,
    /// Files in each leaf folder.
    pub files_per_leaf: u64,
} // End of struct Shape.

impl Shape {
    /// The shape whose entry count is the smallest at or above `target` for its depth.
    #[must_use]
    pub fn for_entries(target: u64) -> Self {
        let depth: u32 = depth_for(target);
        let folders: u64 = folders_below_root(depth);
        let leaves: u64 = FANOUT.pow(depth);
        let files_needed: u64 = target.saturating_sub(folders + 1);
        let files_per_leaf: u64 = files_needed.div_ceil(leaves).max(1);

        Self {
            depth,
            files_per_leaf,
        }
    } // End of fn for_entries.

    /// Every entry of the tree, the root included.
    #[must_use]
    pub fn entries(&self) -> u64 {
        let folders: u64 = folders_below_root(self.depth);
        let files: u64 = FANOUT.pow(self.depth) * self.files_per_leaf;

        1 + folders + files
    } // End of fn entries.
} // End of impl Shape.

/// The deepest depth whose leaves still get [`MIN_FILES_PER_LEAF`] files each (at least 1).
fn depth_for(target: u64) -> u32 {
    let mut depth: u32 = 1;

    while is_deeper_affordable(target, depth) {
        depth += 1;
    } // End of while is_deeper_affordable.

    depth
} // End of fn depth_for.

/// True when one more level still leaves enough files per leaf.
fn is_deeper_affordable(target: u64, depth: u32) -> bool {
    let next_leaves: u64 = FANOUT.saturating_pow(depth + 1);

    next_leaves.saturating_mul(MIN_FILES_PER_LEAF) <= target
} // End of fn is_deeper_affordable.

/// Folders below the root in a full tree of `depth` levels.
fn folders_below_root(depth: u32) -> u64 {
    (1..=depth).map(|level| FANOUT.pow(level)).sum()
} // End of fn folders_below_root.

/// The synthetic volume: every listing is computed from the path.
#[derive(Debug, Clone)]
pub struct SyntheticVolume {
    root: PathBuf,
    shape: Shape,
} // End of struct SyntheticVolume.

impl SyntheticVolume {
    /// A volume whose tree under `root` has `shape`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, shape: Shape) -> Self {
        Self {
            root: root.into(),
            shape,
        }
    } // End of fn new.

    /// The scan root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    } // End of fn root.

    /// The tree's shape.
    #[must_use]
    pub fn shape(&self) -> Shape {
        self.shape
    } // End of fn shape.

    /// The folder's position: its level and its index among the folders of that level.
    fn position(&self, directory: &Path) -> Option<(u32, u64)> {
        let relative: &Path = directory.strip_prefix(&self.root).ok()?;
        let mut level: u32 = 0;
        let mut index: u64 = 0;

        for component in relative.components() {
            let digit: u64 = folder_digit(component)?;
            level += 1;
            index = index * FANOUT + digit;
        } // End of for component.

        let is_inside = level <= self.shape.depth;

        is_inside.then_some((level, index))
    } // End of fn position.

    /// The listing of a non-leaf folder.
    fn folder_listing() -> Vec<EntryMetadata> {
        (0..FANOUT)
            .map(|digit| dir_entry(&format!("d{digit}")))
            .collect()
    } // End of fn folder_listing.

    /// The listing of the leaf folder with index `leaf`.
    fn leaf_listing(&self, leaf: u64) -> Vec<EntryMetadata> {
        (0..self.shape.files_per_leaf)
            .map(|number| synthetic_file(leaf * self.shape.files_per_leaf + number))
            .collect()
    } // End of fn leaf_listing.
} // End of impl SyntheticVolume.

/// The digit of a folder component named `d<digit>`.
fn folder_digit(component: Component<'_>) -> Option<u64> {
    let Component::Normal(name) = component else {
        return None;
    }; // End of let-else name.
    let text: &str = name.to_str()?;
    let digits: &str = text.strip_prefix('d')?;
    let digit: u64 = digits.parse().ok()?;

    (digit < FANOUT).then_some(digit)
} // End of fn folder_digit.

/// The file with global number `number`: deterministic name, size and key.
fn synthetic_file(number: u64) -> EntryMetadata {
    let extension_index: usize = usize::try_from(number % EXTENSION_COUNT).unwrap_or(0);
    let extension: &str = EXTENSIONS.get(extension_index).copied().unwrap_or("bin");
    let name: String = format!("f{number}.{extension}");
    let size: u64 = number.wrapping_mul(SIZE_STEP) % SIZE_LIMIT;
    let key = FileKey {
        volume: VolumeSerial(SERIAL),
        file: FileId(u128::from(number) + 1),
    };

    EntryMetadata {
        file_key: Some(key),
        ..file_entry(&name, size)
    }
} // End of fn synthetic_file.

/// The error for a path outside the synthetic tree.
fn not_found(operation: OsOperation, path: &Path) -> OsError {
    OsError::new(
        operation,
        OsTarget::Path(path.to_path_buf()),
        OsErrorKind::NotFound,
    )
} // End of fn not_found.

impl VolumeSource for SyntheticVolume {
    fn volumes(&self) -> Result<Vec<VolumeInfo>, OsError> {
        Ok(Vec::new())
    } // End of fn volumes.

    fn metadata(&self, path: &Path) -> Result<EntryMetadata, OsError> {
        let is_root = path == self.root;
        let name: &str = path.file_name().and_then(OsStr::to_str).unwrap_or("root");

        if !is_root {
            return Err(not_found(OsOperation::ReadMetadata, path));
        } // End of if not is_root.

        Ok(dir_entry(name))
    } // End of fn metadata.

    fn read_dir(&self, directory: &Path, cancel: &CancelToken) -> Result<DirListing, OsError> {
        cancel.check().map_err(|_| {
            OsError::cancelled(
                OsOperation::ReadDirectory,
                OsTarget::Path(directory.to_path_buf()),
            )
        })?;

        let Some((level, index)) = self.position(directory) else {
            return Err(not_found(OsOperation::ReadDirectory, directory));
        }; // End of let-else position.
        let is_leaf = level == self.shape.depth;
        let entries: Vec<EntryMetadata> = if is_leaf {
            self.leaf_listing(index)
        } else {
            Self::folder_listing()
        }; // End of if is_leaf.

        Ok(DirListing {
            entries,
            issues: Vec::new(),
        })
    } // End of fn read_dir.
} // End of impl VolumeSource for SyntheticVolume.
