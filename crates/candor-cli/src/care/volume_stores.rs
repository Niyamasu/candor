//! The quarantine route of one run: a store on every volume that holds a selected quarantine
//! item, so each item is renamed within its own volume and never copied across volumes.
//! Every quarantined byte therefore stays used until purge (rule 6), whichever drive it is on.

use std::path::{Path, PathBuf};

use candor_core::cleaning::path_compare::ComparablePath;
use candor_core::cleaning::{ConfirmedPlan, PlanAction};
use candor_core::execute::{QuarantineReceipt, QuarantineRoute, VerifiedItem};
use candor_core::quarantine::{QuarantineError, QuarantineIo, QuarantineStore, SessionId};

use super::volume_root_of;

/// One quarantine store per volume, all begun together for one confirmed plan.
#[derive(Debug)]
pub struct VolumeStores<'a> {
    io: QuarantineIo<'a>,
    fixed_volume: Option<PathBuf>,
    stores: Vec<(ComparablePath, QuarantineStore<'a>)>,
} // End of struct VolumeStores.

impl<'a> VolumeStores<'a> {
    /// Stores over `io`; `fixed_volume` (a test or user override) puts every item's store on
    /// that one volume, and items on any other volume are then refused as cross-volume.
    #[must_use]
    pub fn new(io: QuarantineIo<'a>, fixed_volume: Option<&Path>) -> Self {
        Self {
            io,
            fixed_volume: fixed_volume.map(Path::to_path_buf),
            stores: Vec::new(),
        }
    } // End of fn new.

    /// The store volume of an item at `path`.
    fn volume_for(&self, path: &Path) -> PathBuf {
        self.fixed_volume
            .clone()
            .unwrap_or_else(|| volume_root_of(path))
    } // End of fn volume_for.

    /// The distinct store volumes of the plan's selected quarantine items, in item order.
    fn volumes_of(&self, plan: &ConfirmedPlan) -> Vec<PathBuf> {
        let mut volumes: Vec<PathBuf> = Vec::new();
        let mut keys: Vec<ComparablePath> = Vec::new();
        let quarantined = plan
            .selected_items()
            .filter(|item| item.action == PlanAction::Quarantine);

        for item in quarantined {
            let volume: PathBuf = self.volume_for(&item.path);
            let key = ComparablePath::new(&volume);
            let is_new = !keys.iter().any(|known| known.same_volume(&key));

            if is_new {
                keys.push(key);
                volumes.push(volume);
            } // End of if is_new.
        } // End of for item.

        volumes
    } // End of fn volumes_of.

    /// Commits the sessions begun so far (each one empty) after a later volume failed to
    /// begin, so no session is left open; the begin error is the one reported.
    fn close_begun(&mut self) {
        for (_, store) in &mut self.stores {
            // Best effort: an uncommitted empty session is offered for roll back at the next
            // start, and the begin error already stops every quarantine item of the run.
            let _closed = store.commit();
        } // End of for store.

        self.stores.clear();
    } // End of fn close_begun.
} // End of impl VolumeStores.

impl QuarantineRoute for VolumeStores<'_> {
    fn begin(&mut self, plan: &ConfirmedPlan) -> Result<SessionId, QuarantineError> {
        let volumes: Vec<PathBuf> = self.volumes_of(plan);
        let mut first: Option<SessionId> = None;

        for volume in volumes {
            let begun: Result<(QuarantineStore<'_>, SessionId), QuarantineError> =
                begin_store(self.io, &volume, plan);

            match begun {
                Ok((store, id)) => {
                    first.get_or_insert(id);
                    self.stores.push((ComparablePath::new(&volume), store));
                }
                Err(error) => {
                    self.close_begun();
                    return Err(error);
                }
            } // End of match begun.
        } // End of for volume.

        // No selected quarantine item means no session was opened.
        first.ok_or(QuarantineError::NoOpenSession)
    } // End of fn begin.

    fn quarantine(
        &mut self,
        item: &VerifiedItem<'_>,
    ) -> Result<QuarantineReceipt, QuarantineError> {
        let volume = ComparablePath::new(&self.volume_for(&item.item.path));
        let store: Option<&mut QuarantineStore<'_>> = self
            .stores
            .iter_mut()
            .find(|(key, _)| key.same_volume(&volume))
            .map(|(_, store)| store);

        match store {
            Some(store) => store.quarantine(item),
            None => Err(QuarantineError::CrossVolume(item.item.path.clone())),
        } // End of match store.
    } // End of fn quarantine.

    fn commit(&mut self) -> Result<(), QuarantineError> {
        let mut first_error: Option<QuarantineError> = None;

        for (_, store) in &mut self.stores {
            if let Err(error) = store.commit() {
                first_error.get_or_insert(error);
            } // End of if let Err commit.
        } // End of for store.

        first_error.map_or(Ok(()), Err)
    } // End of fn commit.

    fn store_path(&self) -> Option<PathBuf> {
        self.stores.iter().find_map(|(_, store)| store.store_path())
    } // End of fn store_path.
} // End of impl QuarantineRoute for VolumeStores.

/// Opens the store of `volume` and begins its session for `plan`.
fn begin_store<'a>(
    io: QuarantineIo<'a>,
    volume: &Path,
    plan: &ConfirmedPlan,
) -> Result<(QuarantineStore<'a>, SessionId), QuarantineError> {
    let mut store: QuarantineStore<'a> = QuarantineStore::open(volume, io)?;
    let id: SessionId = store.begin(plan)?;

    Ok((store, id))
} // End of fn begin_store.
