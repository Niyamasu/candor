//! Where a quarantine store and its sessions live on a volume.
//!
//! `<volume root>\.candor-quarantine\<session>\` holds `manifest.jsonl` and one entry per
//! moved item, named `item-<id>` (the original name is in the manifest), so names never clash.

use std::path::{Path, PathBuf};

use candor_os::{CancelToken, DirListing, EntryKind};

use super::entry::SessionId;
use super::error::QuarantineError;
use super::io::{QuarantineIo, check_plain_absolute};
use super::journal::JOURNAL_FILE_NAME;
use crate::cleaning::ItemId;

/// The store folder name at a volume root.
pub const STORE_DIR_NAME: &str = ".candor-quarantine";

/// The store folder of the volume whose root is `volume_root`.
#[must_use]
pub fn store_root(volume_root: &Path) -> PathBuf {
    volume_root.join(STORE_DIR_NAME)
} // End of fn store_root.

/// One quarantine session on one volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    volume_root: PathBuf,
    id: SessionId,
    dir: PathBuf,
} // End of struct Session.

impl Session {
    /// Names session `id` on the volume whose root is `volume_root` (nothing is read).
    ///
    /// # Errors
    ///
    /// [`QuarantineError::UnsupportedPath`] for a relative root or a session id that is not
    /// one plain folder name.
    pub fn new(volume_root: &Path, id: SessionId) -> Result<Self, QuarantineError> {
        check_plain_absolute(volume_root)?;

        let dir: PathBuf = store_root(volume_root).join(&id.0);
        let is_plain_name = is_plain_folder_name(&id.0);

        if !is_plain_name {
            return Err(QuarantineError::UnsupportedPath(dir));
        } // End of if not is_plain_name.

        Ok(Self {
            volume_root: volume_root.to_path_buf(),
            id,
            dir,
        })
    } // End of fn new.

    /// The volume root.
    #[must_use]
    pub fn volume_root(&self) -> &Path {
        &self.volume_root
    } // End of fn volume_root.

    /// The session id.
    #[must_use]
    pub fn id(&self) -> &SessionId {
        &self.id
    } // End of fn id.

    /// The session folder.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    } // End of fn dir.

    /// The journal (manifest) file.
    #[must_use]
    pub fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE_NAME)
    } // End of fn journal_path.

    /// Where item `item` is kept inside the session folder.
    #[must_use]
    pub fn stored_path(&self, item: ItemId) -> PathBuf {
        self.dir.join(format!("item-{:010}", item.0))
    } // End of fn stored_path.

    /// The store folder of this session's volume.
    #[must_use]
    pub fn store_root(&self) -> PathBuf {
        store_root(&self.volume_root)
    } // End of fn store_root.
} // End of impl Session.

/// True when `name` is one folder name: not empty, no separators, not `.` or `..`.
fn is_plain_folder_name(name: &str) -> bool {
    let is_dot_name = name == "." || name == "..";
    let has_bad_char = name
        .chars()
        .any(|character| matches!(character, '\\' | '/' | ':') || character.is_control());

    !name.is_empty() && !is_dot_name && !has_bad_char
} // End of fn is_plain_folder_name.

/// Lists the sessions in the store of `volume_root` (folders holding a journal), sorted.
///
/// # Errors
///
/// [`QuarantineError::Os`] when the store folder cannot be listed; a missing store is an empty
/// list.
pub fn list_sessions(
    io: &QuarantineIo<'_>,
    volume_root: &Path,
) -> Result<Vec<Session>, QuarantineError> {
    let root: PathBuf = store_root(volume_root);
    let has_store = io.exists(&root)?;

    if !has_store {
        return Ok(Vec::new());
    } // End of if not has_store.

    let listing: DirListing = io.listing.read_dir(&root, &CancelToken::new())?;
    let mut sessions: Vec<Session> = Vec::new();

    for entry in listing.entries {
        let is_folder = entry.kind() == EntryKind::Directory;
        let name: Option<&str> = entry.name.to_str();

        if let Some(found) = name.filter(|_| is_folder) {
            let session = Session::new(volume_root, SessionId(found.to_owned()))?;
            let has_journal = has_journal(io, &session)?;

            if has_journal {
                sessions.push(session);
            } // End of if has_journal.
        } // End of if let found.
    } // End of for entry.

    sessions.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(sessions)
} // End of fn list_sessions.

/// True when the journal store holds the session's journal (asked through the journal store,
/// which may keep journals apart from the file system, for example in memory during tests).
fn has_journal(io: &QuarantineIo<'_>, session: &Session) -> Result<bool, QuarantineError> {
    let path: PathBuf = session.journal_path();
    let bytes: Option<Vec<u8>> = io
        .journal
        .read(&path)
        .map_err(|source| QuarantineError::journal(&path, source))?;

    Ok(bytes.is_some())
} // End of fn has_journal.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_paths_live_under_the_store() {
        let session = Session::new(Path::new(r"D:\"), SessionId("s1".into())).unwrap();

        assert_eq!(session.dir(), Path::new(r"D:\.candor-quarantine\s1"));
        assert_eq!(
            session.stored_path(ItemId(7)),
            Path::new(r"D:\.candor-quarantine\s1\item-0000000007")
        );
    }

    #[test]
    fn session_ids_must_be_one_plain_name() {
        let parent = Session::new(Path::new(r"D:\"), SessionId("..".into()));
        let nested = Session::new(Path::new(r"D:\"), SessionId(r"a\b".into()));

        assert!(parent.is_err());
        assert!(nested.is_err());
    }
}
