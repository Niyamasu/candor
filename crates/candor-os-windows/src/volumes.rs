//! Volume listing: drive letters and mount points, GUID paths, file system, serial,
//! cluster size, total, free and available bytes, media kind and the system volume.
//!
//! Everything here reads volume metadata only: no volume handle is opened (that would need
//! administrator rights), and the serial comes from the root folder's `FILE_ID_INFO`, so it is
//! the same 64-bit value the walker puts in every [`candor_os::FileKey`].

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf, Prefix};

use candor_os::{MediaKind, OsError, OsOperation, OsTarget, VolumeInfo, VolumeSerial};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_FILES, HANDLE, MAX_PATH};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FindFirstVolumeW,
    FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetDriveTypeW,
    GetVolumeInformationW, GetVolumePathNameW, GetVolumePathNamesForVolumeNameW,
};
use windows::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SetThreadErrorMode, THREAD_ERROR_MODE,
};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::System::WindowsProgramming::{
    DRIVE_CDROM, DRIVE_FIXED, DRIVE_NO_ROOT_DIR, DRIVE_RAMDISK, DRIVE_REMOTE, DRIVE_REMOVABLE,
};
use windows::core::PCWSTR;

use crate::error::{from_windows, win32_from_hresult};
use crate::walker::{open_handle, query_info};
use crate::wide::{from_wide_nul, to_verbatim_wide, to_wide_nul};

/// Buffer length for a volume GUID path, a label or a file-system name (`MAX_PATH` + NUL).
const NAME_CAPACITY: usize = MAX_PATH as usize + 1;

/// First guess for the mount-point list (grown on `ERROR_MORE_DATA`).
const MOUNT_LIST_CAPACITY: usize = 1024;

/// How many times the mount-point buffer may grow before the volume is reported as failed.
const MOUNT_LIST_ATTEMPTS: usize = 4;

/// Where a path's volume stands, as far as a probe needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveState {
    /// No volume is mounted at the path's root.
    NotMounted,
    /// A volume is mounted, on this kind of media.
    Mounted(MediaKind),
} // End of enum DriveState.

/// Lists the mounted volumes with their geometry and space figures.
///
/// A volume with no mount point (a recovery partition) or with no media ready (an empty card
/// reader) is left out: it has no path a scan could start from.
///
/// The per-volume queries run with critical-error dialogs off for this thread, so an empty
/// removable drive never raises a "no disk" dialog.
///
/// # Errors
///
/// [`OsError`] with operation `ListVolumes` when the volume enumeration itself fails, and with
/// operation `ReadVolume` when a volume's mount points cannot be read.
pub fn list_volumes() -> Result<Vec<VolumeInfo>, OsError> {
    let _quiet = CriticalErrorsOff::new();
    let names: Vec<Vec<u16>> = volume_names()?;
    let system_root: Option<PathBuf> = system_volume_root();
    let mut volumes: Vec<VolumeInfo> = Vec::with_capacity(names.len());

    for name in &names {
        let read: Option<VolumeInfo> = read_volume(name, system_root.as_deref())?;

        volumes.extend(read);
    } // End of for name.

    Ok(volumes)
} // End of fn list_volumes.

/// Turns critical-error dialogs off for this thread and restores the previous mode on drop.
struct CriticalErrorsOff {
    /// The mode to restore, when it could be changed.
    previous: Option<THREAD_ERROR_MODE>,
} // End of struct CriticalErrorsOff.

impl CriticalErrorsOff {
    /// Sets `SEM_FAILCRITICALERRORS` for this thread; when that fails, nothing is restored.
    fn new() -> Self {
        let mut previous = THREAD_ERROR_MODE(0);
        // SAFETY: `previous` is a local that outlives the call; the mode is a plain flag.
        let set = unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, Some(&raw mut previous)) };

        Self {
            previous: set.ok().map(|()| previous),
        }
    } // End of fn new.
} // End of impl CriticalErrorsOff.

impl Drop for CriticalErrorsOff {
    fn drop(&mut self) {
        if let Some(previous) = self.previous {
            // SAFETY: restores the mode read in `new`; no output pointer is passed.
            let restored = unsafe { SetThreadErrorMode(previous, None) };

            // Drop cannot report it; a failed restore leaves dialogs off for this thread only.
            drop(restored);
        } // End of if let previous.
    } // End of fn drop.
} // End of impl Drop for CriticalErrorsOff.

/// The mount state and media kind of the volume holding `path` (attributes only).
///
/// # Errors
///
/// [`OsError`] with operation `ProbePath` when the volume root of `path` cannot be resolved.
pub fn drive_state(path: &Path) -> Result<DriveState, OsError> {
    let root: Vec<u16> = volume_root_of(path)?;
    // SAFETY: `root` is a NUL-terminated UTF-16 buffer that outlives the call.
    let drive_type: u32 = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    let is_not_mounted = drive_type == DRIVE_NO_ROOT_DIR;

    if is_not_mounted {
        Ok(DriveState::NotMounted)
    } else {
        Ok(DriveState::Mounted(media_from_drive_type(drive_type)))
    } // End of if is_not_mounted.
} // End of fn drive_state.

/// The 64-bit serial of the volume whose root (or any folder) is `folder`, from `FILE_ID_INFO`.
pub(crate) fn serial_of_folder(folder: &Path) -> Option<VolumeSerial> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS;
    let handle = open_handle(folder, FILE_READ_ATTRIBUTES, flags).ok()?;
    let info: FILE_ID_INFO = query_info(&handle).ok()?;

    Some(VolumeSerial(info.VolumeSerialNumber))
} // End of fn serial_of_folder.

/// Maps a `GetDriveTypeW` result to the portable media kind.
fn media_from_drive_type(drive_type: u32) -> MediaKind {
    match drive_type {
        DRIVE_FIXED => MediaKind::Fixed,
        DRIVE_REMOVABLE => MediaKind::Removable,
        DRIVE_REMOTE => MediaKind::Network,
        DRIVE_CDROM => MediaKind::Optical,
        DRIVE_RAMDISK => MediaKind::RamDisk,
        _ => MediaKind::Unknown,
    } // End of match drive_type.
} // End of fn media_from_drive_type.

/// Owns a `FindFirstVolumeW` search handle and closes it with `FindVolumeClose`.
struct VolumeSearch(HANDLE);

impl Drop for VolumeSearch {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from a successful `FindFirstVolumeW` and is closed only here.
        let closed = unsafe { FindVolumeClose(self.0) };

        // Drop cannot report an error, and a failed close leaves nothing else to release.
        drop(closed);
    } // End of fn drop.
} // End of impl Drop for VolumeSearch.

/// The volume GUID paths (`\\?\Volume{...}\`), each NUL-terminated.
fn volume_names() -> Result<Vec<Vec<u16>>, OsError> {
    let mut buffer: Vec<u16> = vec![0; NAME_CAPACITY];
    // SAFETY: `buffer` is writable for its whole length, which the wrapper passes as the size.
    let first = unsafe { FindFirstVolumeW(&mut buffer) }.map_err(list_error)?;
    let search = VolumeSearch(first);
    let mut names: Vec<Vec<u16>> = vec![nul_terminated(&buffer)];

    loop {
        // SAFETY: `search.0` is an open volume search and `buffer` is writable for its length.
        let next = unsafe { FindNextVolumeW(search.0, &mut buffer) };

        match next {
            Ok(()) => names.push(nul_terminated(&buffer)),
            Err(error) if is_win32(&error, ERROR_NO_MORE_FILES.0) => break,
            Err(error) => return Err(list_error(error)),
        } // End of match next.
    } // End of loop over volumes.

    Ok(names)
} // End of fn volume_names.

/// Reads one volume; `None` when it has no mount point or no media ready.
///
/// # Errors
///
/// [`OsError`] with operation `ReadVolume` when its mount points cannot be read.
fn read_volume(name: &[u16], system_root: Option<&Path>) -> Result<Option<VolumeInfo>, OsError> {
    let mount_points: Vec<PathBuf> = mount_points(name)?;
    let has_no_mount = mount_points.is_empty();

    if has_no_mount {
        return Ok(None);
    } // End of if has_no_mount.

    Ok(read_mounted_volume(name, mount_points, system_root))
} // End of fn read_volume.

/// Reads a mounted volume's details; `None` when it has no media ready.
fn read_mounted_volume(
    name: &[u16],
    mount_points: Vec<PathBuf>,
    system_root: Option<&Path>,
) -> Option<VolumeInfo> {
    let identity: VolumeIdentity = volume_identity(name)?;
    let space: VolumeSpace = volume_space(name)?;
    let id: String = from_wide_nul(name).to_string_lossy().into_owned();
    let guid_path = PathBuf::from(&id);
    let is_system = system_root.is_some_and(|root| mount_points.iter().any(|m| m == root));
    // SAFETY: `name` is a NUL-terminated volume GUID path that outlives the call.
    let drive_type: u32 = unsafe { GetDriveTypeW(PCWSTR(name.as_ptr())) };

    Some(VolumeInfo {
        id,
        mount_points,
        label: identity.label,
        file_system: identity.file_system,
        serial: serial_of_folder(&guid_path),
        total_bytes: space.total,
        free_bytes: space.free,
        available_bytes: space.available,
        cluster_size: cluster_size(name),
        media: media_from_drive_type(drive_type),
        is_system,
    })
} // End of fn read_mounted_volume.

/// Label and file-system name of a volume.
struct VolumeIdentity {
    /// The label, `None` when empty.
    label: Option<String>,
    /// The file-system name.
    file_system: String,
} // End of struct VolumeIdentity.

/// Reads the label and file-system name; `None` when the volume has no media ready.
fn volume_identity(name: &[u16]) -> Option<VolumeIdentity> {
    let mut label_buffer: Vec<u16> = vec![0; NAME_CAPACITY];
    let mut system_buffer: Vec<u16> = vec![0; NAME_CAPACITY];
    // SAFETY: `name` is NUL-terminated; both buffers are writable for their lengths, which the
    // wrapper passes as their sizes; the unused outputs are null.
    let read = unsafe {
        GetVolumeInformationW(
            PCWSTR(name.as_ptr()),
            Some(&mut label_buffer),
            None,
            None,
            None,
            Some(&mut system_buffer),
        )
    };

    read.ok()?;

    let label: String = from_wide_nul(&label_buffer).to_string_lossy().into_owned();
    let file_system: String = from_wide_nul(&system_buffer).to_string_lossy().into_owned();
    let has_label = !label.is_empty();

    Some(VolumeIdentity {
        label: has_label.then_some(label),
        file_system,
    })
} // End of fn volume_identity.

/// Total, free and caller-available bytes of a volume.
struct VolumeSpace {
    /// Total bytes.
    total: u64,
    /// Free bytes.
    free: u64,
    /// Free bytes available to this user.
    available: u64,
} // End of struct VolumeSpace.

/// Reads the space figures; `None` when the volume has no media ready.
fn volume_space(name: &[u16]) -> Option<VolumeSpace> {
    let mut available: u64 = 0;
    let mut total: u64 = 0;
    let mut free: u64 = 0;
    // SAFETY: `name` is NUL-terminated and the three outputs are locals that outlive the call.
    let read = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(name.as_ptr()),
            Some(&raw mut available),
            Some(&raw mut total),
            Some(&raw mut free),
        )
    };

    read.ok()?;

    Some(VolumeSpace {
        total,
        free,
        available,
    })
} // End of fn volume_space.

/// The cluster size in bytes (sectors per cluster times bytes per sector).
fn cluster_size(name: &[u16]) -> Option<u64> {
    let mut sectors_per_cluster: u32 = 0;
    let mut bytes_per_sector: u32 = 0;
    // SAFETY: `name` is NUL-terminated and both outputs are locals that outlive the call.
    let read = unsafe {
        GetDiskFreeSpaceW(
            PCWSTR(name.as_ptr()),
            Some(&raw mut sectors_per_cluster),
            Some(&raw mut bytes_per_sector),
            None,
            None,
        )
    };

    read.ok()?;

    u64::from(sectors_per_cluster).checked_mul(u64::from(bytes_per_sector))
} // End of fn cluster_size.

/// The drive letters and folders a volume is mounted at.
///
/// # Errors
///
/// [`OsError`] with operation `ReadVolume` when the call fails or the list keeps growing past
/// [`MOUNT_LIST_ATTEMPTS`] buffer sizes.
fn mount_points(name: &[u16]) -> Result<Vec<PathBuf>, OsError> {
    let mut buffer: Vec<u16> = vec![0; MOUNT_LIST_CAPACITY];
    let target = || OsTarget::Path(PathBuf::from(from_wide_nul(name)));

    for _attempt in 0..MOUNT_LIST_ATTEMPTS {
        let mut needed: u32 = 0;
        // SAFETY: `name` is NUL-terminated, `buffer` is writable for its length (passed by the
        // wrapper), and `needed` is a local that outlives the call.
        let read = unsafe {
            GetVolumePathNamesForVolumeNameW(
                PCWSTR(name.as_ptr()),
                Some(&mut buffer),
                &raw mut needed,
            )
        };

        match read {
            Ok(()) => return Ok(split_multi_string(&buffer)),
            Err(error) if is_win32(&error, ERROR_MORE_DATA.0) => {
                let doubled: usize = buffer.len().saturating_mul(2);
                let grown: usize = usize::try_from(needed).unwrap_or(0).max(doubled);

                buffer = vec![0; grown];
            }
            Err(error) => return Err(from_windows(OsOperation::ReadVolume, target(), &error)),
        } // End of match read.
    } // End of for _attempt.

    Err(OsError::new(
        OsOperation::ReadVolume,
        target(),
        candor_os::OsErrorKind::InvalidData,
    ))
} // End of fn mount_points.

/// Splits a `REG_MULTI_SZ`-style list (strings separated by NUL, ended by an empty string).
fn split_multi_string(buffer: &[u16]) -> Vec<PathBuf> {
    buffer
        .split(|unit| *unit == 0)
        .take_while(|part| !part.is_empty())
        .map(|part| PathBuf::from(OsString::from_wide(part)))
        .collect()
} // End of fn split_multi_string.

/// The mount point of the volume holding the Windows directory (for `is_system`).
fn system_volume_root() -> Option<PathBuf> {
    let mut buffer: Vec<u16> = vec![0; NAME_CAPACITY];
    // SAFETY: `buffer` is writable for its length, which the wrapper passes as the size.
    let written: u32 = unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) };
    let is_failure = written == 0;

    if is_failure {
        return None;
    } // End of if is_failure.

    let windows_dir = PathBuf::from(from_wide_nul(&buffer));
    let root: Vec<u16> = volume_root_of(&windows_dir).ok()?;

    Some(PathBuf::from(from_wide_nul(&root)))
} // End of fn system_volume_root.

/// The volume mount point (`C:\` or a mount folder) holding `path`, NUL-terminated.
fn volume_root_of(path: &Path) -> Result<Vec<u16>, OsError> {
    let is_relative = !path.is_absolute();

    if is_relative {
        let target = OsTarget::Path(path.to_path_buf());

        return Err(OsError::new(
            OsOperation::ProbePath,
            target,
            candor_os::OsErrorKind::InvalidData,
        ));
    } // End of if is_relative.

    let wide_path: Vec<u16> = to_plain_or_verbatim(path);
    let mut root: Vec<u16> = vec![0; wide_path.len().max(NAME_CAPACITY)];
    // SAFETY: `wide_path` is NUL-terminated and `root` is writable for its length, which the
    // wrapper passes as the size.
    let resolved = unsafe { GetVolumePathNameW(PCWSTR(wide_path.as_ptr()), &mut root) };

    match resolved {
        Ok(()) => Ok(strip_verbatim_prefix(&root)),
        // An unmounted drive letter cannot be resolved; its letter root is still the answer.
        Err(error) => drive_letter_root(path).ok_or_else(|| {
            from_windows(
                OsOperation::ProbePath,
                OsTarget::Path(path.to_path_buf()),
                &error,
            )
        }),
    } // End of match resolved.
} // End of fn volume_root_of.

/// `X:\` for a path that starts with a drive letter (plain or verbatim), NUL-terminated.
fn drive_letter_root(path: &Path) -> Option<Vec<u16>> {
    let first: Option<Component<'_>> = path.components().next();
    let letter: u8 = match first {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return None,
        },
        _ => return None,
    }; // End of match first.
    let root: String = format!("{}:\\", char::from(letter));

    Some(to_wide_nul(OsStr::new(&root)))
} // End of fn drive_letter_root.

/// Short paths stay plain (the volume APIs return plain roots for them); long ones go verbatim.
fn to_plain_or_verbatim(path: &Path) -> Vec<u16> {
    let wide: Vec<u16> = to_wide_nul(path.as_os_str());
    let fits_max_path = wide.len() <= NAME_CAPACITY;

    if fits_max_path {
        wide
    } else {
        to_verbatim_wide(path)
    } // End of if fits_max_path.
} // End of fn to_plain_or_verbatim.

/// Turns `\\?\C:\` into `C:\` (volume GUID paths and plain roots are kept), NUL-terminated.
fn strip_verbatim_prefix(root: &[u16]) -> Vec<u16> {
    let text: OsString = from_wide_nul(root);
    let as_string: String = text.to_string_lossy().into_owned();
    let stripped: &str = as_string
        .strip_prefix(r"\\?\")
        .filter(|rest| !rest.starts_with("Volume{"))
        .unwrap_or(&as_string);

    to_wide_nul(OsStr::new(stripped))
} // End of fn strip_verbatim_prefix.

/// Copies a NUL-padded buffer up to its first NUL and terminates it.
fn nul_terminated(buffer: &[u16]) -> Vec<u16> {
    to_wide_nul(&from_wide_nul(buffer))
} // End of fn nul_terminated.

/// True when `error` wraps the Win32 code `code`.
fn is_win32(error: &windows::core::Error, code: u32) -> bool {
    win32_from_hresult(error.code().0) == Some(code)
} // End of fn is_win32.

/// The error for a failed volume enumeration.
fn list_error(error: windows::core::Error) -> OsError {
    from_windows(OsOperation::ListVolumes, OsTarget::System, &error)
} // End of fn list_error.

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u16> {
        to_wide_nul(OsStr::new(text))
    } // End of fn wide.

    #[test]
    fn multi_string_splits_until_the_empty_entry() {
        let buffer: Vec<u16> = "C:\\\0D:\\mnt\\\0\0junk".encode_utf16().collect();

        let parts = split_multi_string(&buffer);

        assert_eq!(
            parts,
            vec![PathBuf::from("C:\\"), PathBuf::from("D:\\mnt\\")]
        );
    } // End of fn multi_string_splits_until_the_empty_entry.

    #[test]
    fn verbatim_drive_roots_lose_the_prefix_but_guid_paths_keep_it() {
        let drive = from_wide_nul(&strip_verbatim_prefix(&wide(r"\\?\D:\")));
        let guid = from_wide_nul(&strip_verbatim_prefix(&wide(r"\\?\Volume{1}\")));

        assert_eq!(drive, OsString::from(r"D:\"));
        assert_eq!(guid, OsString::from(r"\\?\Volume{1}\"));
    } // End of fn verbatim_drive_roots_lose_the_prefix_but_guid_paths_keep_it.

    #[test]
    fn drive_letter_roots_come_from_plain_and_verbatim_prefixes() {
        let plain = drive_letter_root(Path::new(r"Q:\a\b")).map(|root| from_wide_nul(&root));
        let verbatim = drive_letter_root(Path::new(r"\\?\Q:\a")).map(|root| from_wide_nul(&root));

        assert_eq!(plain, Some(OsString::from(r"Q:\")));
        assert_eq!(verbatim, Some(OsString::from(r"Q:\")));
        assert_eq!(drive_letter_root(Path::new(r"\\server\share\x")), None);
    } // End of fn drive_letter_roots_come_from_plain_and_verbatim_prefixes.

    #[test]
    fn drive_types_map_to_media_kinds() {
        assert_eq!(media_from_drive_type(DRIVE_FIXED), MediaKind::Fixed);
        assert_eq!(media_from_drive_type(DRIVE_REMOTE), MediaKind::Network);
        assert_eq!(media_from_drive_type(99), MediaKind::Unknown);
    } // End of fn drive_types_map_to_media_kinds.

    #[test]
    fn relative_paths_are_refused_by_the_drive_probe() {
        let state = drive_state(Path::new("relative\\x"));

        assert!(state.is_err());
    } // End of fn relative_paths_are_refused_by_the_drive_probe.

    #[test]
    fn the_volume_list_is_not_empty_and_has_a_system_volume() {
        let volumes = list_volumes().unwrap();

        assert!(!volumes.is_empty());
        assert!(volumes.iter().any(|volume| volume.is_system));
        assert!(
            volumes
                .iter()
                .all(|volume| volume.total_bytes >= volume.free_bytes)
        );
    } // End of fn the_volume_list_is_not_empty_and_has_a_system_volume.
} // End of mod tests.
