//! The injected OS services every quarantine operation uses, the clock, and the path guards
//! checked right before each side effect.

use std::fmt;
use std::path::{Component, Path, Prefix};
use std::time::SystemTime;

use candor_os::{
    ContentReader, FileIdentity, FileIdentityInfo, FileOperations, FileTime, OsError, OsErrorKind,
    VolumeSource,
};

use super::error::QuarantineError;
use super::journal::{JournalObserver, JournalStore};
use crate::cleaning::path_compare::ComparablePath;

/// Gives the current time (injected so tests are deterministic).
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> FileTime;
} // End of trait Clock.

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> FileTime {
        // A clock before 1601 or after year 60056 cannot be represented; 0 marks it.
        FileTime::from_system_time(SystemTime::now()).unwrap_or(FileTime(0))
    } // End of fn now.
} // End of impl Clock for SystemClock.

/// A clock that always gives the same time (tests and replays).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedClock(pub FileTime);

impl Clock for FixedClock {
    fn now(&self) -> FileTime {
        self.0
    } // End of fn now.
} // End of impl Clock for FixedClock.

/// The services one quarantine operation uses; every field is a borrowed trait object, so the
/// same code runs on Windows, on the sandbox implementation and on the in-memory fake.
#[derive(Clone, Copy)]
pub struct QuarantineIo<'a> {
    /// Capture, rename, copy, apply metadata, create the store and delete (purge only).
    pub files: &'a dyn FileOperations,
    /// Identity by handle; also answers whether a path exists.
    pub identity: &'a dyn FileIdentity,
    /// Content reads for hashing (refuses cloud placeholders).
    pub content: &'a dyn ContentReader,
    /// Directory listings (folder items and the session list).
    pub listing: &'a dyn VolumeSource,
    /// The durable journal files.
    pub journal: &'a dyn JournalStore,
    /// The clock.
    pub clock: &'a dyn Clock,
    /// Called after every durable record and every side effect (fault injection in tests).
    pub observer: &'a dyn JournalObserver,
} // End of struct QuarantineIo.

impl fmt::Debug for QuarantineIo<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QuarantineIo")
    } // End of fn fmt.
} // End of impl fmt::Debug for QuarantineIo.

impl QuarantineIo<'_> {
    /// The identity of `path`, or `None` when nothing exists there.
    ///
    /// # Errors
    ///
    /// [`QuarantineError::Os`] for any failure other than "not found".
    pub fn probe(&self, path: &Path) -> Result<Option<FileIdentityInfo>, QuarantineError> {
        match self.identity.identify(path) {
            Ok(info) => Ok(Some(info)),
            Err(error) if is_not_found(&error) => Ok(None),
            Err(error) => Err(QuarantineError::Os(error)),
        } // End of match identify.
    } // End of fn probe.

    /// True when something exists at `path`.
    ///
    /// # Errors
    ///
    /// [`QuarantineError::Os`] for any failure other than "not found".
    pub fn exists(&self, path: &Path) -> Result<bool, QuarantineError> {
        let found: Option<FileIdentityInfo> = self.probe(path)?;

        Ok(found.is_some())
    } // End of fn exists.
} // End of impl QuarantineIo.

/// True when `error` means the path does not exist.
fn is_not_found(error: &OsError) -> bool {
    error.kind() == OsErrorKind::NotFound
} // End of fn is_not_found.

/// Refuses relative paths and paths with `.` or `..` segments.
///
/// # Errors
///
/// [`QuarantineError::UnsupportedPath`].
pub(crate) fn check_plain_absolute(path: &Path) -> Result<(), QuarantineError> {
    let is_absolute = path.is_absolute();
    let has_dot_segment = path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir));
    let is_plain = is_absolute && !has_dot_segment;

    if is_plain {
        Ok(())
    } else {
        Err(QuarantineError::UnsupportedPath(path.to_path_buf()))
    } // End of if is_plain.
} // End of fn check_plain_absolute.

/// Refuses `path` unless it is on `volume_root` and outside `store_root`.
///
/// Comparison is case-insensitive with verbatim (`\\?\`) and UNC prefixes folded, so
/// `\\?\D:\x` and `d:\X` are the same place; device paths never match a volume root.
///
/// # Errors
///
/// [`QuarantineError::UnsupportedPath`], [`QuarantineError::CrossVolume`] or
/// [`QuarantineError::InsideStore`].
pub(crate) fn check_placement(
    path: &Path,
    volume_root: &Path,
    store_root: &Path,
) -> Result<(), QuarantineError> {
    check_plain_absolute(path)?;

    let candidate = ComparablePath::new(path);
    let is_local_disk = has_disk_prefix_or_none(path);
    let is_device = candidate.is_device();
    let is_on_volume =
        is_local_disk && !is_device && candidate.is_within(&ComparablePath::new(volume_root));
    let is_in_store = candidate.is_within(&ComparablePath::new(store_root));

    if !is_on_volume {
        return Err(QuarantineError::CrossVolume(path.to_path_buf()));
    } // End of if not is_on_volume.

    if is_in_store {
        return Err(QuarantineError::InsideStore(path.to_path_buf()));
    } // End of if is_in_store.

    Ok(())
} // End of fn check_placement.

/// True when `path` starts with a drive letter (`D:` or `\\?\D:`) or has no prefix at all; a
/// UNC share (even an administrative one such as `\\host\D$`) or a device path is never a
/// place the store renames to or from.
fn has_disk_prefix_or_none(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        Some(
            Component::RootDir | Component::CurDir | Component::ParentDir | Component::Normal(_),
        )
        | None => true,
    } // End of match first component.
} // End of fn has_disk_prefix_or_none.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn root() -> PathBuf {
        PathBuf::from(r"D:\")
    }

    fn store() -> PathBuf {
        PathBuf::from(r"D:\.candor-quarantine")
    }

    #[test]
    fn placement_accepts_a_path_on_the_volume() {
        let accepted = check_placement(Path::new(r"D:\cache\a.tmp"), &root(), &store());

        assert!(accepted.is_ok());
    }

    #[test]
    fn placement_folds_verbatim_and_case() {
        let accepted = check_placement(Path::new(r"\\?\d:\Cache\a.tmp"), &root(), &store());

        assert!(accepted.is_ok());
    }

    #[test]
    fn placement_refuses_another_volume_and_unc() {
        let other = check_placement(Path::new(r"E:\a.tmp"), &root(), &store());
        let unc = check_placement(Path::new(r"\\host\D$\a.tmp"), &root(), &store());

        assert!(matches!(other, Err(QuarantineError::CrossVolume(_))));
        assert!(matches!(unc, Err(QuarantineError::CrossVolume(_))));
    }

    #[test]
    fn placement_refuses_device_paths_and_the_store() {
        let device = check_placement(Path::new(r"\\.\D:\a.tmp"), &root(), &store());
        let inside = check_placement(Path::new(r"D:\.Candor-Quarantine\s\x"), &root(), &store());

        assert!(device.is_err());
        assert!(matches!(inside, Err(QuarantineError::InsideStore(_))));
    }

    #[test]
    fn placement_refuses_parent_segments() {
        let refused = check_placement(Path::new(r"D:\a\..\b"), &root(), &store());

        assert!(matches!(refused, Err(QuarantineError::UnsupportedPath(_))));
    }
}
