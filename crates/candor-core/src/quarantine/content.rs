//! Content hashes for the manifest and for verifying a restore.
//!
//! A file gets the SHA-256 of its unnamed data stream; a folder gets one [`FileDigest`] per
//! entry below it. Links and cloud placeholders are recorded but never opened or followed, so
//! nothing is downloaded and no link target is read.

use std::path::{Path, PathBuf};

use candor_os::{
    CancelToken, ContentHandle, DirListing, EntryKind, EntryMetadata, FileIdentityInfo, OsError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::error::QuarantineError;
use super::io::QuarantineIo;

/// Bytes read per content request while hashing.
const HASH_CHUNK_BYTES: usize = 1 << 20;

/// What a folder entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DigestKind {
    /// A regular file (hashed).
    File,
    /// A folder.
    Directory,
    /// A symbolic link, junction or other name surrogate (moved as itself, never followed).
    Link,
    /// A cloud placeholder (never opened).
    Placeholder,
} // End of enum DigestKind.

/// One entry below a quarantined folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    /// The path relative to the folder item.
    #[serde(with = "crate::cleaning::wide_path")]
    pub relative_path: PathBuf,
    /// What it is.
    pub kind: DigestKind,
    /// Logical size in bytes (0 for folders).
    pub size: u64,
    /// SHA-256 as 64 hex digits, for files only.
    pub sha256: Option<String>,
} // End of struct FileDigest.

/// The content record of one item: the file's hash, or the folder's entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ItemDigest {
    /// SHA-256 of a file's unnamed stream.
    pub sha256: Option<String>,
    /// A folder's entries, sorted by relative path.
    pub files: Vec<FileDigest>,
} // End of struct ItemDigest.

/// Hashes an item the way the manifest records it.
///
/// # Errors
///
/// [`QuarantineError::CloudOnly`] for a placeholder, [`QuarantineError::Os`] for read or listing
/// failures (an unreadable entry fails the whole item, never skipped silently).
pub fn digest_item(
    io: &QuarantineIo<'_>,
    path: &Path,
    identity: &FileIdentityInfo,
) -> Result<ItemDigest, QuarantineError> {
    let is_cloud_only = identity.attributes.is_cloud_only()
        || identity.reparse_tag.is_some_and(|tag| tag.is_cloud());
    let is_link = identity
        .reparse_tag
        .is_some_and(|tag| tag.is_name_surrogate());
    let is_directory = identity.attributes.is_directory();

    if is_cloud_only {
        return Err(QuarantineError::CloudOnly(path.to_path_buf()));
    } // End of if is_cloud_only.

    if is_link {
        return Ok(ItemDigest::default());
    } // End of if is_link.

    if is_directory {
        let files: Vec<FileDigest> = digest_tree(io, path)?;

        return Ok(ItemDigest {
            sha256: None,
            files,
        });
    } // End of if is_directory.

    let sha256: String = hash_file(io, path)?;

    Ok(ItemDigest {
        sha256: Some(sha256),
        files: Vec::new(),
    })
} // End of fn digest_item.

/// SHA-256 of `path`'s unnamed data stream as 64 lowercase hex digits.
///
/// # Errors
///
/// [`QuarantineError::Os`] when the content cannot be opened or read.
pub fn hash_file(io: &QuarantineIo<'_>, path: &Path) -> Result<String, QuarantineError> {
    let mut handle: Box<dyn ContentHandle> = io.content.open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer: Vec<u8> = vec![0; HASH_CHUNK_BYTES];
    let mut offset: u64 = 0;

    loop {
        let read: usize = handle.read_at(offset, &mut buffer)?;
        let is_end = read == 0;

        if is_end {
            break;
        } // End of if is_end.

        let chunk: &[u8] = buffer.get(..read).unwrap_or_default();

        hasher.update(chunk);
        offset = offset.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    } // End of loop read.

    let digest: [u8; 32] = hasher.finalize().into();

    Ok(to_hex(&digest))
} // End of fn hash_file.

/// Lowercase hex of `bytes`.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));

    for byte in bytes {
        // Both nibbles are below 16, so from_digit always succeeds; '0' is unreachable.
        let high: char = char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0');
        let low: char = char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0');

        text.push(high);
        text.push(low);
    } // End of for byte.

    text
} // End of fn to_hex.

/// One entry found below a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeEntry {
    /// The path relative to the folder.
    pub(crate) relative_path: PathBuf,
    /// What it is.
    pub(crate) kind: DigestKind,
    /// Logical size.
    pub(crate) size: u64,
} // End of struct TreeEntry.

/// Lists every entry below `root` without following links (iterative, sorted).
///
/// # Errors
///
/// [`QuarantineError::Os`] when a folder cannot be listed or an entry could not be read.
pub(crate) fn walk_tree(
    io: &QuarantineIo<'_>,
    root: &Path,
) -> Result<Vec<TreeEntry>, QuarantineError> {
    let cancel = CancelToken::new();
    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut pending: Vec<PathBuf> = vec![PathBuf::new()];

    while let Some(relative_dir) = pending.pop() {
        let listing: DirListing = io.listing.read_dir(&root.join(&relative_dir), &cancel)?;

        refuse_listing_issues(listing.issues)?;

        for metadata in listing.entries {
            let entry: TreeEntry = tree_entry(&relative_dir, &metadata);
            let is_folder = entry.kind == DigestKind::Directory;

            if is_folder {
                pending.push(entry.relative_path.clone());
            } // End of if is_folder.

            entries.push(entry);
        } // End of for metadata.
    } // End of while let relative_dir.

    entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(entries)
} // End of fn walk_tree.

/// Fails on the first entry the listing could not read (never skipped silently).
fn refuse_listing_issues(issues: Vec<candor_os::EntryIssue>) -> Result<(), OsError> {
    match issues.into_iter().next() {
        Some(issue) => Err(issue.error),
        None => Ok(()),
    } // End of match first issue.
} // End of fn refuse_listing_issues.

/// Maps one listed entry.
fn tree_entry(relative_dir: &Path, metadata: &EntryMetadata) -> TreeEntry {
    let kind: DigestKind = match metadata.kind() {
        EntryKind::File => DigestKind::File,
        EntryKind::Directory => DigestKind::Directory,
        EntryKind::Symlink | EntryKind::Junction | EntryKind::OtherReparse => DigestKind::Link,
        EntryKind::CloudPlaceholder => DigestKind::Placeholder,
    }; // End of match kind.
    let size: u64 = match kind {
        DigestKind::File | DigestKind::Placeholder => metadata.logical_size,
        DigestKind::Directory | DigestKind::Link => 0,
    }; // End of match size.

    TreeEntry {
        relative_path: relative_dir.join(&metadata.name),
        kind,
        size,
    }
} // End of fn tree_entry.

/// Digests every entry below `root`: files are hashed, the rest recorded.
///
/// # Errors
///
/// As [`walk_tree`] and [`hash_file`].
pub(crate) fn digest_tree(
    io: &QuarantineIo<'_>,
    root: &Path,
) -> Result<Vec<FileDigest>, QuarantineError> {
    let entries: Vec<TreeEntry> = walk_tree(io, root)?;
    let mut digests: Vec<FileDigest> = Vec::with_capacity(entries.len());

    for entry in entries {
        let is_file = entry.kind == DigestKind::File;
        let sha256: Option<String> = if is_file {
            Some(hash_file(io, &root.join(&entry.relative_path))?)
        } else {
            None
        }; // End of if is_file.

        digests.push(FileDigest {
            relative_path: entry.relative_path,
            kind: entry.kind,
            size: entry.size,
            sha256,
        });
    } // End of for entry.

    Ok(digests)
} // End of fn digest_tree.

/// True when the item at `path` has the content the manifest recorded.
///
/// # Errors
///
/// As [`digest_item`].
pub(crate) fn matches_manifest(
    io: &QuarantineIo<'_>,
    path: &Path,
    expected: &ItemDigest,
) -> Result<bool, QuarantineError> {
    let Some(identity) = io.probe(path)? else {
        return Ok(false);
    }; // End of let-else identity.
    let actual: ItemDigest = digest_item(io, path, &identity)?;

    Ok(actual == *expected)
} // End of fn matches_manifest.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_lowercase_and_two_digits_per_byte() {
        assert_eq!(to_hex(&[0x00, 0xab, 0x0f]), "00ab0f");
    }
}
