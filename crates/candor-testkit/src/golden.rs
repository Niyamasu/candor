//! Golden trees: `rules/tests/<rule-id>/tree.toml` describes a temp tree and the exact items
//! one rule must find in it.
//!
//! Format (schema 1):
//!
//! ```toml
//! schema = 1
//! rule = "win.user-temp"
//!
//! [[entry]]
//! path = "{known:Temp}\\old.tmp"   # a rule root form plus a relative suffix
//! kind = "file"                    # file | dir | junction
//! size = 4096                      # files only
//! age_days = 10                    # last-write time is this many days before the test's now
//! expected = true                  # the rule must propose exactly the entries marked true
//! in_use = false                   # the fake in-use probe reports it held open
//! target = "{known:Profile}\\Docs" # junctions only
//! ```
//!
//! Paths resolve through `FakeKnownFolders::under(sandbox)`, so every entry lands inside the
//! sandbox.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use candor_os::{KnownFolder, KnownFolders};
use serde::{Deserialize, Serialize};

use crate::fakes::cleaning::FakeKnownFolders;
use crate::sandbox::{Sandbox, SandboxError};
use crate::tree_builder::EntryTimes;

/// Seconds per day.
const SECONDS_PER_DAY: u64 = 86_400;

/// The golden-tree schema version this build reads.
pub const GOLDEN_SCHEMA: u32 = 1;

/// One golden tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenTree {
    /// Must equal [`GOLDEN_SCHEMA`].
    pub schema: u32,
    /// The rule under test.
    pub rule: String,
    /// The entries, created in order (parents first).
    #[serde(rename = "entry", default)]
    pub entries: Vec<GoldenEntry>,
} // End of struct GoldenTree.

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GoldenKind {
    /// A file of `size` bytes.
    File,
    /// A folder.
    Dir,
    /// A junction to `target` (created without admin rights).
    Junction,
} // End of enum GoldenKind.

/// One entry of a golden tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenEntry {
    /// `{env:NAME}` or `{known:Folder}` plus a relative suffix.
    pub path: String,
    /// File, folder or junction.
    pub kind: GoldenKind,
    /// Size in bytes (files).
    #[serde(default)]
    pub size: u64,
    /// Days between the last-write time and the test's now.
    #[serde(default)]
    pub age_days: u32,
    /// True when the rule must propose this entry.
    #[serde(default)]
    pub expected: bool,
    /// True when the fake in-use probe reports it held open (so it must be skipped).
    #[serde(default)]
    pub in_use: bool,
    /// The junction target (junctions only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
} // End of struct GoldenEntry.

/// Why a golden tree could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GoldenError {
    /// The file could not be read.
    #[error("golden tree {path:?}: {source}")]
    Io {
        /// The file.
        path: std::path::PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The TOML is invalid or has unknown fields.
    #[error("golden tree {path:?} is invalid: {detail}")]
    Invalid {
        /// The file.
        path: std::path::PathBuf,
        /// The parser's description.
        detail: String,
    },
    /// An entry path is not `{known:...}` or `{env:...}` plus a safe relative suffix.
    #[error("golden entry path {path:?} is not a valid root form")]
    BadPath {
        /// The path text.
        path: String,
    },
    /// A junction entry has no target.
    #[error("golden junction {path:?} has no target")]
    MissingTarget {
        /// The path text.
        path: String,
    },
    /// The sandbox refused a path or an I/O call failed.
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    /// A Windows fixture (junction) could not be created.
    #[error("golden fixture {path:?} could not be created: {detail}")]
    Fixture {
        /// The entry path.
        path: PathBuf,
        /// The fixture's description of the failure.
        detail: String,
    },
    /// Junctions exist only on Windows.
    #[error("golden junction {path:?} needs Windows")]
    Unsupported {
        /// The entry path.
        path: PathBuf,
    },
} // End of enum GoldenError.

/// What [`GoldenTree::build`] made.
#[derive(Debug)]
pub struct BuiltTree {
    /// The known folders every entry path resolved through (all inside the sandbox).
    pub folders: FakeKnownFolders,
    /// Every entry created, in file order.
    pub created: Vec<PathBuf>,
    /// The entries marked `expected = true`, in file order.
    pub expected: Vec<PathBuf>,
    /// The entries marked `in_use = true`, in file order.
    pub in_use: Vec<PathBuf>,
} // End of struct BuiltTree.

impl GoldenTree {
    /// Reads one `tree.toml`.
    ///
    /// # Errors
    ///
    /// [`GoldenError`] for an unreadable file, invalid TOML or another schema version.
    pub fn load(path: &Path) -> Result<Self, GoldenError> {
        let text: String = std::fs::read_to_string(path).map_err(|source| GoldenError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let tree: Self = toml::from_str(&text).map_err(|error| GoldenError::Invalid {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        let is_supported = tree.schema == GOLDEN_SCHEMA;

        if is_supported {
            Ok(tree)
        } else {
            Err(GoldenError::Invalid {
                path: path.to_path_buf(),
                detail: format!("schema {} is not supported", tree.schema),
            })
        } // End of if is_supported.
    } // End of fn load.

    /// Creates every entry inside `sandbox` (paths through `FakeKnownFolders::under`), then
    /// sets each last-write time to `now` minus `age_days` (children first, junctions left
    /// alone so their targets keep their own times).
    ///
    /// # Errors
    ///
    /// [`GoldenError`] for a bad entry path, a path the sandbox refuses, an I/O failure or a
    /// junction that cannot be made.
    pub fn build(&self, sandbox: &Sandbox, now: SystemTime) -> Result<BuiltTree, GoldenError> {
        let folders = FakeKnownFolders::under(sandbox.path());
        let mut created: Vec<(PathBuf, &GoldenEntry)> = Vec::with_capacity(self.entries.len());

        for entry in &self.entries {
            let path: PathBuf =
                resolve_golden_path(&entry.path, &folders).ok_or_else(|| GoldenError::BadPath {
                    path: entry.path.clone(),
                })?;

            create_entry(sandbox, &folders, entry, &path)?;
            created.push((path, entry));
        } // End of for entry.

        for (path, entry) in created.iter().rev() {
            set_age(sandbox, path, entry, now)?;
        } // End of for created.

        let expected: Vec<PathBuf> = paths_where(&created, |entry| entry.expected);
        let in_use: Vec<PathBuf> = paths_where(&created, |entry| entry.in_use);
        let created: Vec<PathBuf> = created.into_iter().map(|(path, _)| path).collect();

        Ok(BuiltTree {
            folders,
            created,
            expected,
            in_use,
        })
    } // End of fn build.
} // End of impl GoldenTree.

/// Resolves `{known:Folder}suffix` or `{env:NAME}suffix` through `folders`; `None` for any
/// other form, an unknown folder or variable, or a suffix that is absolute or climbs.
#[must_use]
pub fn resolve_golden_path(text: &str, folders: &dyn KnownFolders) -> Option<PathBuf> {
    let rest: &str = text.strip_prefix('{')?;
    let (base_text, suffix) = rest.split_once('}')?;
    let parts: Vec<&str> = suffix
        .split(['\\', '/'])
        .filter(|part| !part.is_empty())
        .collect();
    let is_safe = parts
        .iter()
        .all(|part| *part != ".." && *part != "." && !part.contains(':'));

    if !is_safe {
        return None;
    } // End of if not is_safe.

    let mut path: PathBuf = base_path(base_text, folders)?;

    for part in parts {
        path.push(part);
    } // End of for part.

    Some(path)
} // End of fn resolve_golden_path.

/// The folder a root base names.
fn base_path(base_text: &str, folders: &dyn KnownFolders) -> Option<PathBuf> {
    if let Some(name) = base_text.strip_prefix("env:") {
        return folders
            .env_var(OsString::from(name).as_os_str())
            .map(PathBuf::from);
    } // End of if env base.

    let folder: KnownFolder = known_folder(base_text.strip_prefix("known:")?)?;

    folders.path(folder).ok()
} // End of fn base_path.

/// The known folder a golden path may name.
fn known_folder(name: &str) -> Option<KnownFolder> {
    match name {
        "Profile" => Some(KnownFolder::Profile),
        "LocalAppData" => Some(KnownFolder::LocalAppData),
        "RoamingAppData" => Some(KnownFolder::RoamingAppData),
        "UserPrograms" => Some(KnownFolder::UserPrograms),
        "Downloads" => Some(KnownFolder::Downloads),
        "Temp" => Some(KnownFolder::Temp),
        "Windows" => Some(KnownFolder::Windows),
        "ProgramFiles" => Some(KnownFolder::ProgramFiles),
        "ProgramData" => Some(KnownFolder::ProgramData),
        "UserProfiles" => Some(KnownFolder::UserProfiles),
        _ => None,
    } // End of match name.
} // End of fn known_folder.

/// Creates one entry (its parents too).
fn create_entry(
    sandbox: &Sandbox,
    folders: &FakeKnownFolders,
    entry: &GoldenEntry,
    path: &Path,
) -> Result<(), GoldenError> {
    let tree = sandbox.tree();

    match entry.kind {
        GoldenKind::File => {
            if let Some(parent) = path.parent() {
                tree.dir(parent)?;
            } // End of if let parent.

            tree.file(path, entry.size)?;
        }
        GoldenKind::Dir => {
            tree.dir(path)?;
        }
        GoldenKind::Junction => {
            let target_text: &str =
                entry
                    .target
                    .as_deref()
                    .ok_or_else(|| GoldenError::MissingTarget {
                        path: entry.path.clone(),
                    })?;
            let target: PathBuf =
                resolve_golden_path(target_text, folders).ok_or_else(|| GoldenError::BadPath {
                    path: target_text.to_owned(),
                })?;

            tree.dir(&target)?;

            if let Some(parent) = path.parent() {
                tree.dir(parent)?;
            } // End of if let parent.

            create_junction(sandbox, path, &target)?;
        }
    } // End of match entry.kind.

    Ok(())
} // End of fn create_entry.

/// Makes a junction with `mklink /J`, both ends checked by the sandbox first.
#[cfg(windows)]
fn create_junction(sandbox: &Sandbox, link: &Path, target: &Path) -> Result<(), GoldenError> {
    crate::windows_fixtures::create_junction(sandbox, link, target)
        .map(drop)
        .map_err(|error| GoldenError::Fixture {
            path: link.to_path_buf(),
            detail: error.to_string(),
        })
} // End of fn create_junction.

/// Junctions exist only on Windows.
#[cfg(not(windows))]
fn create_junction(_sandbox: &Sandbox, link: &Path, _target: &Path) -> Result<(), GoldenError> {
    Err(GoldenError::Unsupported {
        path: link.to_path_buf(),
    })
} // End of fn create_junction.

/// Sets an entry's last-write time to `now` minus its age (junctions untouched).
fn set_age(
    sandbox: &Sandbox,
    path: &Path,
    entry: &GoldenEntry,
    now: SystemTime,
) -> Result<(), GoldenError> {
    let is_junction = entry.kind == GoldenKind::Junction;

    if is_junction {
        return Ok(());
    } // End of if is_junction.

    let age = Duration::from_secs(u64::from(entry.age_days).saturating_mul(SECONDS_PER_DAY));
    let modified: SystemTime = now.checked_sub(age).unwrap_or(SystemTime::UNIX_EPOCH);
    let times = EntryTimes {
        modified: Some(modified),
        accessed: None,
        created: None,
    };

    sandbox.tree().set_times(path, times)?;
    Ok(())
} // End of fn set_age.

/// The paths of the entries `keep` selects, in file order.
fn paths_where(
    created: &[(PathBuf, &GoldenEntry)],
    keep: impl Fn(&GoldenEntry) -> bool,
) -> Vec<PathBuf> {
    created
        .iter()
        .filter(|(_, entry)| keep(entry))
        .map(|(path, _)| path.clone())
        .collect()
} // End of fn paths_where.
