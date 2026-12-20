//! Purge (permanent deletion of quarantined items) and retention offers.
//!
//! Purge is its own confirmation: [`plan_purge`] lists every item and the bytes it frees, the
//! user confirms that plan's [`PurgeHash`] ([`ConfirmedPurge::confirm`]), and only then
//! [`purge`] deletes, journaling `purging` before and `purged` after each item. It cannot be
//! undone. Sessions older than [`RETENTION_DAYS`] are only *offered* for purge
//! ([`retention_offers`]); nothing is ever purged silently.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use candor_os::{FileTime, Message};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::content::{TreeEntry, to_hex, walk_tree};
use super::entry::SessionId;
use super::error::QuarantineError;
use super::io::QuarantineIo;
use super::journal::{JournalRecord, JournalWriter};
use super::layout::{Session, list_sessions};
use super::restore::cancel;
use super::state::{ItemState, Prepared, SessionState};
use crate::cleaning::ItemId;

/// Days a session is kept before it is offered for purge (the plan's proposal).
pub const RETENTION_DAYS: u64 = 30;

/// 100-ns ticks per day.
const TICKS_PER_DAY: u64 = 864_000_000_000;

/// A purge plan's SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PurgeHash(pub [u8; 32]);

impl fmt::Display for PurgeHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&to_hex(&self.0))
    } // End of fn fmt.
} // End of impl fmt::Display for PurgeHash.

impl FromStr for PurgeHash {
    type Err = QuarantineError;

    /// Parses 64 hex digits (either case).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let is_right_length = text.len() == 64;
        let mut bytes: [u8; 32] = [0; 32];

        if !is_right_length {
            return Err(QuarantineError::PurgePlanChanged);
        } // End of if not is_right_length.

        for (slot, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
            let pair_text: &str =
                std::str::from_utf8(pair).map_err(|_bad| QuarantineError::PurgePlanChanged)?;

            *slot = u8::from_str_radix(pair_text, 16)
                .map_err(|_bad| QuarantineError::PurgePlanChanged)?;
        } // End of for slot.

        Ok(Self(bytes))
    } // End of fn from_str.
} // End of impl FromStr for PurgeHash.

/// One item a purge would delete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeLine {
    /// The item.
    pub item: ItemId,
    /// Where it came from.
    #[serde(with = "crate::cleaning::wide_path")]
    pub original_path: PathBuf,
    /// Where it is in the store.
    #[serde(with = "crate::cleaning::wide_path")]
    pub stored_path: PathBuf,
    /// Bytes freed: a file's allocated size (logical when unknown), a folder's logical bytes.
    pub bytes: u64,
} // End of struct PurgeLine.

/// Every item a purge would delete and the bytes it would free.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgePlan {
    /// The session.
    pub session: SessionId,
    /// Every item, in id order.
    pub lines: Vec<PurgeLine>,
    /// The sum of the lines' bytes.
    pub total_bytes: u64,
    /// The hash the user confirms.
    pub hash: PurgeHash,
} // End of struct PurgePlan.

impl PurgePlan {
    /// The confirmation text: bytes freed and that it cannot be undone.
    #[must_use]
    pub fn warning(&self) -> Message {
        let items: u64 = u64::try_from(self.lines.len()).unwrap_or(u64::MAX);

        Message::new("quarantine-purge-confirm")
            .with_arg("items", items)
            .with_arg("bytes", self.total_bytes)
    } // End of fn warning.
} // End of impl PurgePlan.

/// A purge plan the user confirmed by its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedPurge {
    plan: PurgePlan,
} // End of struct ConfirmedPurge.

impl ConfirmedPurge {
    /// Confirms `plan` when `presented` equals its recomputed hash.
    ///
    /// # Errors
    ///
    /// [`QuarantineError::PurgePlanChanged`] when the plan or the hash differ.
    pub fn confirm(plan: PurgePlan, presented: &PurgeHash) -> Result<Self, QuarantineError> {
        let actual: PurgeHash = hash_lines(&plan.session, &plan.lines)?;
        let is_same = actual == *presented && actual == plan.hash;

        if !is_same {
            return Err(QuarantineError::PurgePlanChanged);
        } // End of if not is_same.

        Ok(Self { plan })
    } // End of fn confirm.

    /// The confirmed plan.
    #[must_use]
    pub fn plan(&self) -> &PurgePlan {
        &self.plan
    } // End of fn plan.
} // End of impl ConfirmedPurge.

/// What a purge did.
#[derive(Debug, Default)]
pub struct PurgeSummary {
    /// Items deleted.
    pub purged: Vec<ItemId>,
    /// Their bytes, as planned (the caller measures real free space before and after).
    pub planned_bytes_freed: u64,
    /// Items that could not be deleted (they stay in the store; a folder may be partly gone).
    pub failed: Vec<(ItemId, QuarantineError)>,
} // End of struct PurgeSummary.

/// Plans purging `items` of `session` (every stored item when `items` is `None`).
///
/// # Errors
///
/// [`QuarantineError::NotQuarantined`] for an item not in the store, journal errors.
pub fn plan_purge(
    io: &QuarantineIo<'_>,
    session: &Session,
    items: Option<&[ItemId]>,
) -> Result<PurgePlan, QuarantineError> {
    let state: SessionState = SessionState::load(io, session)?;
    let chosen: Vec<ItemId> = match items {
        Some(list) => list.to_vec(),
        None => stored_items(&state),
    }; // End of match items.
    let mut lines: Vec<PurgeLine> = Vec::with_capacity(chosen.len());

    for item in chosen {
        lines.push(purge_line(state.stored_item(item)?));
    } // End of for item.

    lines.sort_by_key(|line| line.item);
    lines.dedup_by_key(|line| line.item);
    build_plan(session.id().clone(), lines)
} // End of fn plan_purge.

/// The ids of every item in the store.
fn stored_items(state: &SessionState) -> Vec<ItemId> {
    state
        .items
        .iter()
        .filter(|(_, item_state)| item_state.stored().is_some())
        .map(|(item, _)| *item)
        .collect()
} // End of fn stored_items.

/// The purge line of one stored item.
fn purge_line(prepared: &Prepared) -> PurgeLine {
    PurgeLine {
        item: prepared.entry.item,
        original_path: prepared.entry.original_path.clone(),
        stored_path: prepared.entry.stored_path.clone(),
        bytes: prepared.stored_bytes(),
    }
} // End of fn purge_line.

/// A plan with its total and hash.
fn build_plan(session: SessionId, lines: Vec<PurgeLine>) -> Result<PurgePlan, QuarantineError> {
    let total_bytes: u64 = lines
        .iter()
        .fold(0_u64, |total, line| total.saturating_add(line.bytes));
    let hash: PurgeHash = hash_lines(&session, &lines)?;

    Ok(PurgePlan {
        session,
        lines,
        total_bytes,
        hash,
    })
} // End of fn build_plan.

/// SHA-256 of the canonical JSON of `{session, lines}`.
fn hash_lines(session: &SessionId, lines: &[PurgeLine]) -> Result<PurgeHash, QuarantineError> {
    #[derive(Serialize)]
    struct Hashed<'a> {
        session: &'a SessionId,
        lines: &'a [PurgeLine],
    }

    let view = Hashed { session, lines };
    let encode = |source: serde_json::Error| QuarantineError::Encode {
        path: PathBuf::new(),
        source,
    };
    let value: serde_json::Value = serde_json::to_value(&view).map_err(encode)?;
    let canonical: Vec<u8> = serde_json::to_vec(&value).map_err(encode)?;
    let digest: [u8; 32] = Sha256::digest(&canonical).into();

    Ok(PurgeHash(digest))
} // End of fn hash_lines.

/// Deletes every item of a confirmed purge plan permanently.
///
/// The plan is checked against the journal first: an item that is no longer in the store
/// refuses the whole purge ([`QuarantineError::PurgePlanChanged`]).
///
/// # Errors
///
/// [`QuarantineError::PurgePlanChanged`], journal errors. A single item's delete failure is
/// in [`PurgeSummary::failed`].
pub fn purge(
    io: &QuarantineIo<'_>,
    session: &Session,
    confirmed: &ConfirmedPurge,
) -> Result<PurgeSummary, QuarantineError> {
    let mut state: SessionState = SessionState::load(io, session)?;
    let plan: &PurgePlan = confirmed.plan();
    let is_this_session = plan.session == *session.id();
    let current: PurgePlan = plan_purge_from(&state, plan)?;

    if !(is_this_session && current.hash == plan.hash) {
        return Err(QuarantineError::PurgePlanChanged);
    } // End of if plan changed.

    let writer: JournalWriter<'_> = state.writer(*io)?;
    let record = JournalRecord::Purging {
        purge_hash: plan.hash,
        items: plan.lines.iter().map(|line| line.item).collect(),
        at: writer.now(),
    };

    writer.append(&record)?;
    state.record(&record)?;
    purge_lines(io, &writer, &mut state, &plan.lines)
} // End of fn purge.

/// Recomputes `plan` from the current journal state.
fn plan_purge_from(state: &SessionState, plan: &PurgePlan) -> Result<PurgePlan, QuarantineError> {
    let mut lines: Vec<PurgeLine> = Vec::with_capacity(plan.lines.len());

    for line in &plan.lines {
        let prepared: &Prepared = state
            .stored_item(line.item)
            .map_err(|_gone| QuarantineError::PurgePlanChanged)?;

        lines.push(purge_line(prepared));
    } // End of for line.

    build_plan(state.session.id().clone(), lines)
} // End of fn plan_purge_from.

/// Deletes each line's stored item and records the result.
fn purge_lines(
    io: &QuarantineIo<'_>,
    writer: &JournalWriter<'_>,
    state: &mut SessionState,
    lines: &[PurgeLine],
) -> Result<PurgeSummary, QuarantineError> {
    let mut summary = PurgeSummary::default();

    for line in lines {
        let deleted: Result<(), QuarantineError> = delete_stored(io, &line.stored_path);

        match deleted {
            Ok(()) => {
                writer.acted(line.item);
                mark_purged(writer, state, line.item)?;
                summary.purged.push(line.item);
                summary.planned_bytes_freed =
                    summary.planned_bytes_freed.saturating_add(line.bytes);
            }
            Err(error) => {
                cancel(writer, state, line.item)?;
                summary.failed.push((line.item, error));
            }
        } // End of match deleted.
    } // End of for line.

    Ok(summary)
} // End of fn purge_lines.

/// Writes `purged`.
pub(crate) fn mark_purged(
    writer: &JournalWriter<'_>,
    state: &mut SessionState,
    item: ItemId,
) -> Result<(), QuarantineError> {
    let record = JournalRecord::Purged {
        item,
        at: writer.now(),
    };

    writer.append(&record)?;
    state.record(&record)
} // End of fn mark_purged.

/// Deletes a stored file, link or folder (deepest entries first; links as themselves).
pub(crate) fn delete_stored(io: &QuarantineIo<'_>, stored: &Path) -> Result<(), QuarantineError> {
    let Some(identity) = io.probe(stored)? else {
        return Ok(());
    }; // End of let-else identity.
    let is_link = identity
        .reparse_tag
        .is_some_and(|tag| tag.is_name_surrogate());
    let is_folder = identity.attributes.is_directory() && !is_link;

    if is_folder {
        let mut entries: Vec<TreeEntry> = walk_tree(io, stored)?;

        entries.sort_by_key(|entry| std::cmp::Reverse(entry.relative_path.components().count()));

        for entry in entries {
            let child: PathBuf = stored.join(&entry.relative_path);

            io.files.delete_permanently(&child)?;
        } // End of for entry.
    } // End of if is_folder.

    io.files.delete_permanently(stored)?;
    Ok(())
} // End of fn delete_stored.

/// A session old enough to be offered for purge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionOffer {
    /// The session.
    pub session: Session,
    /// When it began.
    pub began_at: FileTime,
    /// Items still in the store.
    pub items: u64,
    /// Their bytes.
    pub bytes: u64,
} // End of struct RetentionOffer.

impl RetentionOffer {
    /// The offer text (never acted on without the user's purge confirmation).
    #[must_use]
    pub fn message(&self) -> Message {
        Message::new("quarantine-retention-offer")
            .with_arg("session", self.session.id().0.clone())
            .with_arg("items", self.items)
            .with_arg("bytes", self.bytes)
            .with_arg("days", RETENTION_DAYS)
    } // End of fn message.
} // End of impl RetentionOffer.

/// Sessions of `volume_root` that began more than `max_age_days` before `now` and still hold
/// items. Nothing is deleted here.
///
/// # Errors
///
/// Listing and journal errors.
pub fn retention_offers(
    io: &QuarantineIo<'_>,
    volume_root: &Path,
    now: FileTime,
    max_age_days: u64,
) -> Result<Vec<RetentionOffer>, QuarantineError> {
    let max_age_ticks: u64 = max_age_days.saturating_mul(TICKS_PER_DAY);
    let mut offers: Vec<RetentionOffer> = Vec::new();

    for session in list_sessions(io, volume_root)? {
        let state: SessionState = SessionState::load(io, &session)?;
        let age: u64 = now.0.saturating_sub(state.intent.at.0);
        let is_old = age > max_age_ticks;
        let stored: Vec<&Prepared> = state.items.values().filter_map(ItemState::stored).collect();
        let has_items = !stored.is_empty();

        if is_old && has_items {
            offers.push(retention_offer(session, state.intent.at, &stored));
        } // End of if old with items.
    } // End of for session.

    Ok(offers)
} // End of fn retention_offers.

/// The offer for one session.
fn retention_offer(session: Session, began_at: FileTime, stored: &[&Prepared]) -> RetentionOffer {
    let items: u64 = u64::try_from(stored.len()).unwrap_or(u64::MAX);
    let bytes: u64 = stored.iter().fold(0_u64, |total, prepared| {
        total.saturating_add(prepared.stored_bytes())
    });

    RetentionOffer {
        session,
        began_at,
        items,
        bytes,
    }
} // End of fn retention_offer.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_hash_round_trips_through_text() {
        let hash = PurgeHash([0xab; 32]);
        let parsed: PurgeHash = hash.to_string().parse().unwrap();

        assert_eq!(parsed, hash);
        assert!("zz".parse::<PurgeHash>().is_err());
    }

    #[test]
    fn a_different_line_changes_the_hash() {
        let line = PurgeLine {
            item: ItemId(1),
            original_path: PathBuf::from(r"D:\a"),
            stored_path: PathBuf::from(r"D:\.candor-quarantine\s\item-0000000001"),
            bytes: 10,
        };
        let session = SessionId("s".into());
        let first: PurgeHash = hash_lines(&session, std::slice::from_ref(&line)).unwrap();
        let changed = PurgeLine { bytes: 11, ..line };
        let second: PurgeHash = hash_lines(&session, &[changed]).unwrap();

        assert_ne!(first, second);
    }
}
