//! Property test on the in-memory file system: no sequence of quarantine, restore, restore as
//! copy, purge and "someone took the original path" loses or duplicates an item. After every
//! step each file is in exactly one place: at its original path (same key and content), in one
//! session's store with a manifest line, or purged with a `purged` record.

#![forbid(unsafe_code)]

mod quarantine_support;

#[cfg(test)]
mod properties {
    use std::path::{Path, PathBuf};

    use candor_core::cleaning::{ItemId, ItemKind};
    use candor_core::quarantine::{
        ConfirmedPurge, ItemState, QuarantineError, Session, SessionState, plan_purge, purge,
        restore, restore_as_copy,
    };
    use candor_os::{FileKey, FileOperations};
    use proptest::prelude::*;

    use super::quarantine_support::{Env, Line, confirmed, run_session};

    /// One step of a scenario; indices are taken modulo what exists.
    #[derive(Debug, Clone)]
    enum Op {
        Quarantine(u8),
        Restore(usize, usize),
        RestoreCopy(usize, usize),
        Purge(usize, usize),
        Occupy(usize),
        Free(usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            any::<u8>().prop_map(Op::Quarantine),
            (0..8_usize, 0..8_usize).prop_map(|(s, f)| Op::Restore(s, f)),
            (0..8_usize, 0..8_usize).prop_map(|(s, f)| Op::RestoreCopy(s, f)),
            (0..8_usize, 0..8_usize).prop_map(|(s, f)| Op::Purge(s, f)),
            (0..8_usize).prop_map(Op::Occupy),
            (0..8_usize).prop_map(Op::Free),
        ]
    }

    struct TrackedFile {
        path: PathBuf,
        key: FileKey,
        content: Vec<u8>,
    }

    struct World {
        env: Env,
        files: Vec<TrackedFile>,
        /// Each session with the file index of each of its items (item id = position).
        sessions: Vec<(Session, Vec<usize>)>,
        copies: usize,
    }

    impl World {
        fn new(count: usize) -> Self {
            let env = Env::new();
            let mut files = Vec::new();

            env.fs.add_dir(Path::new(r"F:\copies")).unwrap();

            for index in 0..count {
                let path = PathBuf::from(format!(r"F:\data\f{index}.bin"));
                let content = format!("file {index}").into_bytes();
                let key = env.fs.add_file(&path, &content).unwrap();

                files.push(TrackedFile { path, key, content });
            }

            Self {
                env,
                files,
                sessions: Vec::new(),
                copies: 0,
            }
        }

        fn is_home(&self, file: usize) -> bool {
            let tracked = &self.files[file];

            self.env.fs.key(&tracked.path) == Some(tracked.key)
        }

        fn quarantine(&mut self, mask: u8) {
            let chosen: Vec<usize> = (0..self.files.len())
                .filter(|index| mask & (1 << index) != 0 && self.is_home(*index))
                .collect();

            if chosen.is_empty() {
                return;
            }

            let lines: Vec<Line> = chosen
                .iter()
                .map(|index| Line {
                    path: self.files[*index].path.clone(),
                    key: self.files[*index].key,
                    kind: ItemKind::File,
                    links: 1,
                })
                .collect();
            let plan_id = format!("plan-{}", self.sessions.len());
            let plan = confirmed(&lines, &plan_id);
            let (session, results) = run_session(self.env.io(), &plan);

            for result in results {
                result.unwrap();
            }

            // The fixed clock gives every session the same time; the plan id keeps names apart.
            self.sessions.push((session, chosen));
        }

        fn item_of(&self, session: usize, file: usize) -> Option<(Session, ItemId)> {
            let (found, members) = self.sessions.get(session % self.sessions.len().max(1))?;
            let position = members.iter().position(|member| *member == file)?;

            Some((found.clone(), ItemId(u32::try_from(position).unwrap())))
        }

        fn apply(&mut self, op: &Op) {
            let count = self.files.len();

            match op {
                Op::Quarantine(mask) => self.quarantine(*mask),
                Op::Restore(session, file) => {
                    if let Some((found, item)) = self.item_of(*session, file % count) {
                        restore(&self.env.io(), &found, &[item]).unwrap();
                    }
                }
                Op::RestoreCopy(session, file) => {
                    if let Some((found, item)) = self.item_of(*session, file % count) {
                        let target = PathBuf::from(format!(r"F:\copies\c{}.bin", self.copies));

                        self.copies += 1;

                        let copied = restore_as_copy(&self.env.io(), &found, item, &target);

                        assert!(
                            copied.is_ok()
                                || matches!(copied, Err(QuarantineError::NotQuarantined { .. }))
                        );
                    }
                }
                Op::Purge(session, file) => {
                    if let Some((found, item)) = self.item_of(*session, file % count) {
                        match plan_purge(&self.env.io(), &found, Some(&[item])) {
                            Ok(plan) => {
                                let confirmed_purge =
                                    ConfirmedPurge::confirm(plan.clone(), &plan.hash).unwrap();
                                let summary =
                                    purge(&self.env.io(), &found, &confirmed_purge).unwrap();

                                assert!(summary.failed.is_empty());
                            }
                            Err(QuarantineError::NotQuarantined { .. }) => {}
                            Err(other) => panic!("unexpected purge plan error: {other:?}"),
                        }
                    }
                }
                Op::Occupy(file) => {
                    let path = self.files[file % count].path.clone();

                    if !self.env.fs.exists(&path) {
                        self.env.fs.add_file(&path, b"intruder").unwrap();
                    }
                }
                Op::Free(file) => {
                    let index = file % count;
                    let path = self.files[index].path.clone();
                    let is_intruder = self.env.fs.exists(&path) && !self.is_home(index);

                    if is_intruder {
                        self.env.fs.delete_permanently(&path).unwrap();
                    }
                }
            }
        }

        /// Every file is in exactly one place, and the store holds what its manifest says.
        fn check(&self) {
            let states: Vec<SessionState> = self
                .sessions
                .iter()
                .map(|(session, _)| SessionState::load(&self.env.io(), session).unwrap())
                .collect();

            for state in &states {
                assert!(
                    !state.is_unfinished(),
                    "a finished operation left a pending step"
                );
            }

            for (index, tracked) in self.files.iter().enumerate() {
                let home = usize::from(self.is_home(index));
                let mut stored = 0;
                let mut purged = 0;

                for ((_, members), state) in self.sessions.iter().zip(&states) {
                    let Some(position) = members.iter().position(|member| *member == index) else {
                        continue;
                    };
                    let item = ItemId(u32::try_from(position).unwrap());

                    match &state.items[&item] {
                        ItemState::Stored(prepared) => {
                            let content = self.env.fs.content(&prepared.entry.stored_path);

                            assert_eq!(content.as_deref(), Some(tracked.content.as_slice()));
                            assert_eq!(
                                self.env.fs.key(&prepared.entry.stored_path),
                                Some(tracked.key)
                            );
                            stored += 1;
                        }
                        ItemState::Purged => purged += 1,
                        ItemState::Original | ItemState::Restored { .. } => {}
                        other => panic!("pending state after a finished step: {other:?}"),
                    }
                }

                assert_eq!(
                    home + stored + purged,
                    1,
                    "file {index}: home {home}, stored {stored}, purged {purged}"
                );

                if home == 1 {
                    let content = self.env.fs.content(&tracked.path).unwrap();

                    assert_eq!(content, tracked.content);
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(192))]

        #[test]
        fn quarantine_restore_and_purge_never_lose_or_duplicate_an_item(
            count in 1_usize..6,
            ops in prop::collection::vec(op(), 1..24),
        ) {
            let mut world = World::new(count);

            for step in &ops {
                world.apply(step);
                world.check();
            }
        }
    }
}
