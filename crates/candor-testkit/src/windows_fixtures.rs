//! Windows-only fixtures for integration tests inside a [`crate::Sandbox`]: sparse files,
//! compressed files, junctions, deny-ACE folders and shortcut files.
//!
//! Every function checks its paths with [`Sandbox::check`] first, so nothing outside the
//! sandbox is touched. The fixtures run the tools Windows ships (`fsutil`, `compact`, `cmd`
//! `mklink`, `icacls`) or the standard library, none of which needs administrator rights;
//! symlinks need Developer Mode or administrator rights and report
//! [`SymlinkOutcome::NotPermitted`] instead of failing. Tool output is in the system language,
//! so success is judged by exit status only.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::sandbox::{Sandbox, SandboxError};

/// `ERROR_PRIVILEGE_NOT_HELD`, returned when symlinks are not allowed for this user.
const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

/// The well-known SID of Everyone, used for deny entries.
const EVERYONE_SID: &str = "*S-1-1-0";

/// The `icacls` right "read data / list folder".
const LIST_FOLDER_RIGHT: &str = "(RD)";

/// The CLSID every shell link header carries (`00021401-0000-0000-C000-000000000046`).
const SHELL_LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Shell link header size (MS-SHLLINK 2.1).
const LINK_HEADER_SIZE: u32 = 0x4C;

/// `HasLinkInfo | IsUnicode`.
const LINK_FLAGS: u32 = 0x0000_0002 | 0x0000_0080;

/// `FILE_ATTRIBUTE_ARCHIVE` for the target.
const TARGET_ATTRIBUTES: u32 = 0x20;

/// `SW_SHOWNORMAL`.
const SHOW_NORMAL: u32 = 1;

/// LinkInfo header size with the Unicode offsets (MS-SHLLINK 2.3).
const LINK_INFO_HEADER_SIZE: u32 = 0x24;

/// `VolumeIDAndLocalBasePath`.
const LINK_INFO_LOCAL: u32 = 0x1;

/// VolumeID size with an empty label: four `u32` fields and one NUL.
const VOLUME_ID_SIZE: u32 = 0x11;

/// `DRIVE_FIXED`.
const DRIVE_FIXED: u32 = 3;

/// The classic `MAX_PATH` limit (260 including the NUL).
const CLASSIC_PATH_LIMIT: usize = 259;

/// A failed fixture.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FixtureError {
    /// The sandbox refused a path.
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    /// A Windows tool could not start or returned a failure status.
    #[error("{program} failed for {path}: {detail}")]
    Tool {
        /// The tool name.
        program: String,
        /// The path it worked on.
        path: PathBuf,
        /// Exit status or start error, with the tool's error output.
        detail: String,
    },
    /// A file-system call failed.
    #[error("cannot {action} {path}")]
    Io {
        /// What was being done.
        action: &'static str,
        /// The path.
        path: PathBuf,
        /// The cause.
        #[source]
        source: io::Error,
    },
} // End of enum FixtureError.

/// A WOF algorithm accepted by `compact /exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WofAlgorithm {
    /// XPRESS with 4 KiB chunks.
    Xpress4k,
    /// XPRESS with 8 KiB chunks.
    Xpress8k,
    /// XPRESS with 16 KiB chunks.
    Xpress16k,
    /// LZX.
    Lzx,
} // End of enum WofAlgorithm.

impl WofAlgorithm {
    /// The `compact` switch for this algorithm.
    fn switch(self) -> &'static str {
        match self {
            Self::Xpress4k => "/exe:xpress4k",
            Self::Xpress8k => "/exe:xpress8k",
            Self::Xpress16k => "/exe:xpress16k",
            Self::Lzx => "/exe:lzx",
        } // End of match self.
    } // End of fn switch.
} // End of impl WofAlgorithm.

/// Whether a symlink fixture could be created.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymlinkOutcome {
    /// The link exists at this path.
    Created(PathBuf),
    /// This user may not create symlinks (no Developer Mode, not elevated).
    NotPermitted,
} // End of enum SymlinkOutcome.

/// Marks a sandbox file sparse and deallocates `length` bytes from `offset` (`fsutil sparse`).
///
/// # Errors
///
/// [`FixtureError`] when the path leaves the sandbox or `fsutil` fails.
pub fn make_sparse(
    sandbox: &Sandbox,
    relative: impl AsRef<Path>,
    offset: u64,
    length: u64,
) -> Result<PathBuf, FixtureError> {
    let path: PathBuf = sandbox.check(relative.as_ref())?;
    let offset_text: String = offset.to_string();
    let length_text: String = length.to_string();

    run_tool("fsutil", &path, &["sparse", "setflag"], &[])?;
    run_tool(
        "fsutil",
        &path,
        &["sparse", "setrange"],
        &[offset_text.as_str(), length_text.as_str()],
    )?;
    Ok(path)
} // End of fn make_sparse.

/// NTFS-compresses a sandbox file (`compact /c`).
///
/// # Errors
///
/// [`FixtureError`] when the path leaves the sandbox or `compact` fails.
pub fn compress_ntfs(
    sandbox: &Sandbox,
    relative: impl AsRef<Path>,
) -> Result<PathBuf, FixtureError> {
    let path: PathBuf = sandbox.check(relative.as_ref())?;

    run_tool("compact", &path, &["/c"], &[])?;
    Ok(path)
} // End of fn compress_ntfs.

/// WOF-compresses a sandbox file (`compact /c /exe:<algorithm>`).
///
/// # Errors
///
/// [`FixtureError`] when the path leaves the sandbox or `compact` fails.
pub fn compress_wof(
    sandbox: &Sandbox,
    relative: impl AsRef<Path>,
    algorithm: WofAlgorithm,
) -> Result<PathBuf, FixtureError> {
    let path: PathBuf = sandbox.check(relative.as_ref())?;

    run_tool("compact", &path, &["/c", algorithm.switch()], &[])?;
    Ok(path)
} // End of fn compress_wof.

/// Creates a junction at `link` pointing to the sandbox folder `target` (`mklink /J`).
///
/// # Errors
///
/// [`FixtureError`] when a path leaves the sandbox or `mklink` fails.
pub fn create_junction(
    sandbox: &Sandbox,
    link: impl AsRef<Path>,
    target: impl AsRef<Path>,
) -> Result<PathBuf, FixtureError> {
    let link_path: PathBuf = sandbox.check(link.as_ref())?;
    let target_path: PathBuf = sandbox.check(target.as_ref())?;
    let target_text: &OsStr = target_path.as_os_str();
    let output = Command::new("cmd")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(tool_path(&link_path))
        .arg(tool_path(Path::new(target_text)))
        .output();

    check_output("mklink", &link_path, output)?;
    Ok(link_path)
} // End of fn create_junction.

/// Creates a folder symlink at `link` pointing to the sandbox folder `target`.
///
/// # Errors
///
/// [`FixtureError`] when a path leaves the sandbox or creation fails for a reason other
/// than a missing privilege.
pub fn create_dir_symlink(
    sandbox: &Sandbox,
    link: impl AsRef<Path>,
    target: impl AsRef<Path>,
) -> Result<SymlinkOutcome, FixtureError> {
    let link_path: PathBuf = sandbox.check(link.as_ref())?;
    let target_path: PathBuf = sandbox.check(target.as_ref())?;

    match std::os::windows::fs::symlink_dir(&target_path, &link_path) {
        Ok(()) => Ok(SymlinkOutcome::Created(link_path)),
        Err(error) if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            Ok(SymlinkOutcome::NotPermitted)
        }
        Err(source) => Err(FixtureError::Io {
            action: "create symlink",
            path: link_path,
            source,
        }),
    } // End of match symlink_dir.
} // End of fn create_dir_symlink.

/// Creates a hard link at `link` to the existing sandbox file `existing`.
///
/// # Errors
///
/// [`FixtureError`] when a path leaves the sandbox or the link cannot be created.
pub fn create_hard_link(
    sandbox: &Sandbox,
    link: impl AsRef<Path>,
    existing: impl AsRef<Path>,
) -> Result<PathBuf, FixtureError> {
    let link_path: PathBuf = sandbox.check(link.as_ref())?;
    let existing_path: PathBuf = sandbox.check(existing.as_ref())?;

    fs::hard_link(&existing_path, &link_path).map_err(|source| FixtureError::Io {
        action: "create hard link",
        path: link_path.clone(),
        source,
    })?;
    Ok(link_path)
} // End of fn create_hard_link.

/// Keeps a deny-list entry for Everyone on a sandbox folder; removes it when dropped.
#[derive(Debug)]
#[must_use = "the deny entry is removed as soon as the guard is dropped"]
pub struct DenyListGuard {
    /// The folder carrying the deny entry.
    path: PathBuf,
    /// False once the entry was removed.
    is_active: bool,
} // End of struct DenyListGuard.

impl DenyListGuard {
    /// The folder carrying the deny entry.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    } // End of fn path.

    /// Removes the deny entry now, reporting a failure.
    ///
    /// # Errors
    ///
    /// [`FixtureError::Tool`] when `icacls` fails.
    pub fn restore(mut self) -> Result<(), FixtureError> {
        self.is_active = false;
        remove_deny_entry(&self.path)
    } // End of fn restore.
} // End of impl DenyListGuard.

impl Drop for DenyListGuard {
    fn drop(&mut self) {
        let is_still_active = self.is_active;

        if is_still_active {
            // Drop cannot return the error; a test that needs it calls `restore` instead,
            // and the sandbox removal reports a folder that stays locked.
            drop(remove_deny_entry(&self.path));
        } // End of if is_still_active.
    } // End of fn drop.
} // End of impl Drop for DenyListGuard.

/// Adds a "deny list folder" entry for Everyone to a sandbox folder (`icacls /deny`).
///
/// # Errors
///
/// [`FixtureError`] when the path leaves the sandbox or `icacls` fails.
pub fn deny_listing(
    sandbox: &Sandbox,
    relative: impl AsRef<Path>,
) -> Result<DenyListGuard, FixtureError> {
    let path: PathBuf = sandbox.check(relative.as_ref())?;
    let entry: String = format!("{EVERYONE_SID}:{LIST_FOLDER_RIGHT}");

    run_tool("icacls", &path, &[], &["/deny", entry.as_str()])?;
    Ok(DenyListGuard {
        path,
        is_active: true,
    })
} // End of fn deny_listing.

/// Removes the deny entries for Everyone (`icacls /remove:d`).
fn remove_deny_entry(path: &Path) -> Result<(), FixtureError> {
    run_tool("icacls", path, &[], &["/remove:d", EVERYONE_SID])
} // End of fn remove_deny_entry.

/// Writes a `.lnk` file at `relative` whose local base path is `target`.
///
/// # Errors
///
/// [`FixtureError`] when the path leaves the sandbox or the file cannot be written.
pub fn write_shortcut(
    sandbox: &Sandbox,
    relative: impl AsRef<Path>,
    target: &Path,
) -> Result<PathBuf, FixtureError> {
    let path: PathBuf = sandbox.check(relative.as_ref())?;
    let bytes: Vec<u8> = shortcut_bytes(target);

    fs::write(&path, bytes).map_err(|source| FixtureError::Io {
        action: "write shortcut",
        path: path.clone(),
        source,
    })?;
    Ok(path)
} // End of fn write_shortcut.

/// Builds a minimal shell link (MS-SHLLINK): a header plus a LinkInfo with the local base
/// path in ANSI (non-ASCII characters as `?`) and in UTF-16, and the terminal block.
#[must_use]
pub fn shortcut_bytes(target: &Path) -> Vec<u8> {
    let link_info: Vec<u8> = link_info_bytes(target);
    let mut bytes: Vec<u8> = Vec::with_capacity(76 + link_info.len() + 4);

    bytes.extend_from_slice(&link_header_bytes());
    bytes.extend_from_slice(&link_info);
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes
} // End of fn shortcut_bytes.

/// The 76-byte shell link header.
fn link_header_bytes() -> Vec<u8> {
    let mut header: Vec<u8> = Vec::with_capacity(76);

    header.extend_from_slice(&LINK_HEADER_SIZE.to_le_bytes());
    header.extend_from_slice(&SHELL_LINK_CLSID);
    header.extend_from_slice(&LINK_FLAGS.to_le_bytes());
    header.extend_from_slice(&TARGET_ATTRIBUTES.to_le_bytes());
    header.extend_from_slice(&[0_u8; 24]);
    header.extend_from_slice(&0_u32.to_le_bytes());
    header.extend_from_slice(&0_i32.to_le_bytes());
    header.extend_from_slice(&SHOW_NORMAL.to_le_bytes());
    // HotKey (2), Reserved1 (2), Reserved2 (4), Reserved3 (4).
    header.extend_from_slice(&[0_u8; 12]);
    header
} // End of fn link_header_bytes.

/// The LinkInfo structure for a local target.
fn link_info_bytes(target: &Path) -> Vec<u8> {
    let target_text: String = target.to_string_lossy().into_owned();
    let ansi: Vec<u8> = ansi_nul(&target_text);
    let unicode: Vec<u8> = utf16_nul(&target_text);
    let volume_id_offset: u32 = LINK_INFO_HEADER_SIZE;
    let base_path_offset: u32 = volume_id_offset + VOLUME_ID_SIZE;
    let suffix_offset: u32 = base_path_offset + len_u32(&ansi);
    let base_unicode_offset: u32 = suffix_offset + 1;
    let suffix_unicode_offset: u32 = base_unicode_offset + len_u32(&unicode);
    let total_size: u32 = suffix_unicode_offset + 2;
    let mut info: Vec<u8> = Vec::with_capacity(total_size as usize);

    for field in [
        total_size,
        LINK_INFO_HEADER_SIZE,
        LINK_INFO_LOCAL,
        volume_id_offset,
        base_path_offset,
        0,
        suffix_offset,
        base_unicode_offset,
        suffix_unicode_offset,
    ] {
        info.extend_from_slice(&field.to_le_bytes());
    } // End of for field.

    info.extend_from_slice(&volume_id_bytes());
    info.extend_from_slice(&ansi);
    info.push(0);
    info.extend_from_slice(&unicode);
    info.extend_from_slice(&[0_u8; 2]);
    info
} // End of fn link_info_bytes.

/// A VolumeID for a fixed drive with serial 0 and an empty label.
fn volume_id_bytes() -> Vec<u8> {
    let label_offset: u32 = 0x10;
    let mut volume: Vec<u8> = Vec::with_capacity(VOLUME_ID_SIZE as usize);

    for field in [VOLUME_ID_SIZE, DRIVE_FIXED, 0, label_offset] {
        volume.extend_from_slice(&field.to_le_bytes());
    } // End of for field.

    volume.push(0);
    volume
} // End of fn volume_id_bytes.

/// ASCII bytes (others as `?`) with a terminating NUL.
fn ansi_nul(text: &str) -> Vec<u8> {
    text.chars()
        .map(|character| {
            u8::try_from(character)
                .ok()
                .filter(u8::is_ascii)
                .unwrap_or(b'?')
        })
        .chain(std::iter::once(0))
        .collect()
} // End of fn ansi_nul.

/// UTF-16LE bytes with a terminating NUL unit.
fn utf16_nul(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
} // End of fn utf16_nul.

/// A buffer length as `u32` (shortcut fields are 32-bit; test paths are far shorter).
fn len_u32(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
} // End of fn len_u32.

/// Runs `program before... path after...` and checks its exit status.
fn run_tool(
    program: &str,
    path: &Path,
    before: &[&str],
    after: &[&str],
) -> Result<(), FixtureError> {
    let output = Command::new(program)
        .args(before)
        .arg(tool_path(path))
        .args(after)
        .output();

    check_output(program, path, output)
} // End of fn run_tool.

/// The path as the Windows tools accept it: `compact` refuses the `\\?\` prefix, so a
/// local path short enough for the classic limit loses it; longer paths keep it.
fn tool_path(path: &Path) -> PathBuf {
    let text: String = path.to_string_lossy().into_owned();
    let plain: Option<&str> = text
        .strip_prefix(r"\\?\")
        .filter(|rest| !rest.starts_with("UNC\\") && rest.len() < CLASSIC_PATH_LIMIT);

    plain.map_or_else(|| path.to_path_buf(), PathBuf::from)
} // End of fn tool_path.

/// Turns a tool's output into success or a [`FixtureError::Tool`].
fn check_output(
    program: &str,
    path: &Path,
    output: io::Result<Output>,
) -> Result<(), FixtureError> {
    let detail: Option<String> = match output {
        Ok(done) if done.status.success() => None,
        Ok(done) => Some(format!(
            "{}: {}{}",
            done.status,
            String::from_utf8_lossy(&done.stderr),
            String::from_utf8_lossy(&done.stdout)
        )),
        Err(error) => Some(error.to_string()),
    }; // End of match output.

    match detail {
        None => Ok(()),
        Some(text) => Err(FixtureError::Tool {
            program: program.to_owned(),
            path: path.to_path_buf(),
            detail: text,
        }),
    } // End of match detail.
} // End of fn check_output.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_header_and_link_info_follow_ms_shllink() {
        let bytes = shortcut_bytes(Path::new(r"D:\x\target.txt"));

        assert_eq!(link_header_bytes().len(), 76);

        assert_eq!(&bytes[0..4], &0x4C_u32.to_le_bytes());
        assert_eq!(&bytes[4..20], &SHELL_LINK_CLSID);
        assert_eq!(&bytes[20..24], &LINK_FLAGS.to_le_bytes());

        let info = &bytes[76..];
        let info_size = u32::from_le_bytes(info[0..4].try_into().unwrap()) as usize;
        let base_offset = u32::from_le_bytes(info[16..20].try_into().unwrap()) as usize;
        let ansi_end = info[base_offset..].iter().position(|b| *b == 0).unwrap();

        assert_eq!(
            &info[base_offset..base_offset + ansi_end],
            br"D:\x\target.txt"
        );
        assert_eq!(bytes.len(), 76 + info_size + 4);
        assert_eq!(&bytes[bytes.len() - 4..], &[0, 0, 0, 0]);
    } // End of fn shortcut_header_and_link_info_follow_ms_shllink.

    #[test]
    fn non_ascii_targets_keep_unicode_and_mark_ansi() {
        assert_eq!(ansi_nul("aé"), vec![b'a', b'?', 0]);
        assert_eq!(utf16_nul("é"), vec![0xE9, 0, 0, 0]);
    } // End of fn non_ascii_targets_keep_unicode_and_mark_ansi.
} // End of mod tests.
