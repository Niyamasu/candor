//! Property tests of the storage engine over random in-memory trees (no disk is touched):
//! a folder's size is the sum of its children; each file key is charged once whatever the
//! walk order; no cloud-only file is ever opened; duplicate groups only hold equal content.

#![forbid(unsafe_code)]

#[cfg(test)]
mod properties {

    use std::collections::{HashMap, HashSet};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use candor_core::storage::RunControl;
    use candor_core::storage::aggregate::{
        SizeBasis, charged_bytes, is_charged_elsewhere, is_folder,
    };
    use candor_core::storage::analyses::broken_shortcuts::{ShortcutSources, check_shortcuts};
    use candor_core::storage::analyses::duplicates::{DuplicateOptions, find_duplicates};
    use candor_core::storage::scan::{ScanOptions, ScanOutcome, scan};
    use candor_core::storage::tree::{NodeFlags, NodeId};
    use candor_os::{
        CancelToken, EntryMetadata, FileAttributes, FileId, FileKey, NullProgress, OsErrorKind,
        VolumeSerial,
    };
    use candor_testkit::fakes::volume::file_entry;
    use candor_testkit::fakes::{FakeContent, FakeProbe, FakeVolume};
    use proptest::prelude::*;
    use proptest::sample::Index;

    /// One generated file.
    #[derive(Debug, Clone)]
    struct ModelFile {
        folder: Index,
        size: u64,
        link_group: Option<u8>,
        cloud: bool,
        content_seed: u8,
    } // End of struct ModelFile.

    /// A generated tree: folder parents, files and folders whose listing fails.
    #[derive(Debug, Clone)]
    struct Model {
        folder_parents: Vec<Index>,
        files: Vec<ModelFile>,
        failing: Vec<Index>,
    } // End of struct Model.

    /// A resolved file of the model.
    #[derive(Debug, Clone)]
    struct PlacedFile {
        path: PathBuf,
        folder: usize,
        size: u64,
        key: FileKey,
        link_group: Option<u8>,
        cloud: bool,
        content: Vec<u8>,
    } // End of struct PlacedFile.

    fn model_file() -> impl Strategy<Value = ModelFile> {
        (
            any::<Index>(),
            1_u64..12,
            prop::option::weighted(0.25, 0_u8..3),
            prop::bool::weighted(0.15),
            0_u8..3,
        )
            .prop_map(
                |(folder, size, link_group, cloud, content_seed)| ModelFile {
                    folder,
                    size,
                    link_group: if cloud { None } else { link_group },
                    cloud,
                    content_seed,
                },
            )
    }

    fn model() -> impl Strategy<Value = Model> {
        (
            prop::collection::vec(any::<Index>(), 0..8),
            prop::collection::vec(model_file(), 0..30),
            prop::collection::vec(any::<Index>(), 0..2),
        )
            .prop_map(|(folder_parents, files, failing)| Model {
                folder_parents,
                files,
                failing,
            })
    }

    /// Folder paths: folder 0 is the root; folder i hangs under one of the folders before it.
    fn folder_paths(model: &Model) -> (Vec<PathBuf>, Vec<usize>) {
        let mut paths: Vec<PathBuf> = vec![PathBuf::from("R:\\")];
        let mut parents: Vec<usize> = vec![0];

        for (offset, parent_index) in model.folder_parents.iter().enumerate() {
            let number = offset + 1;
            let parent = parent_index.index(number);
            let path = paths[parent].join(format!("d{number}"));

            paths.push(path);
            parents.push(parent);
        }

        (paths, parents)
    }

    /// Content whose first and last bytes are equal across seeds, so partial hashes collide and
    /// only the full hash tells files apart.
    fn content(size: u64, seed: u8) -> Vec<u8> {
        let length = usize::try_from(size).unwrap();

        (0..length)
            .map(|position| {
                if position == length / 2 {
                    b'a' + seed
                } else {
                    b'x'
                }
            })
            .collect()
    }

    fn place_files(model: &Model, folders: &[PathBuf]) -> Vec<PlacedFile> {
        model
            .files
            .iter()
            .enumerate()
            .map(|(number, file)| {
                let folder = file.folder.index(folders.len());
                let name = if file.cloud {
                    format!("c{number}.lnk")
                } else {
                    format!("f{number}.bin")
                };
                let key_number = file
                    .link_group
                    .map_or(u128::try_from(number).unwrap(), |group| {
                        1_000 + u128::from(group)
                    });
                // Every name of one hard-linked file has the same size and bytes.
                let size = file
                    .link_group
                    .map_or(file.size, |group| 20 + u64::from(group));
                let seed = file.link_group.unwrap_or(file.content_seed);

                PlacedFile {
                    path: folders[folder].join(name),
                    folder,
                    size,
                    key: FileKey {
                        volume: VolumeSerial(1),
                        file: FileId(key_number),
                    },
                    link_group: file.link_group,
                    cloud: file.cloud,
                    content: content(size, seed),
                }
            })
            .collect()
    }

    fn failing_folders(model: &Model, folder_count: usize) -> HashSet<usize> {
        // The root never fails, so every case has something to scan.
        model
            .failing
            .iter()
            .map(|index| index.index(folder_count))
            .filter(|folder| *folder != 0)
            .collect()
    }

    fn build_volume(
        folders: &[PathBuf],
        files: &[PlacedFile],
        failing: &HashSet<usize>,
    ) -> FakeVolume {
        let mut volume = FakeVolume::new("R:\\");

        for folder in folders.iter().skip(1) {
            volume.add_dir(folder);
        }

        for file in files {
            volume.add_entry(&file.path, metadata(file));
        }

        for folder in failing {
            volume.fail_folder(&folders[*folder], OsErrorKind::AccessDenied);
        }

        volume
    }

    fn metadata(file: &PlacedFile) -> EntryMetadata {
        let cloud_bits = if file.cloud {
            FileAttributes::RECALL_ON_DATA_ACCESS
        } else {
            0
        };
        let link_count = if file.link_group.is_some() { 2 } else { 1 };

        EntryMetadata {
            name: OsString::from("set-by-add-entry"),
            file_key: Some(file.key),
            attributes: FileAttributes(FileAttributes::ARCHIVE | cloud_bits),
            link_count: Some(link_count),
            ..file_entry("x", file.size)
        }
    }

    fn build_content(files: &[PlacedFile]) -> FakeContent {
        let mut content = FakeContent::new();

        for file in files {
            if file.cloud {
                content.add_cloud_only(file.path.clone());
            } else {
                content.add(file.path.clone(), file.content.clone());
            }
        }

        content
    }

    fn run_scan(volume: &FakeVolume, workers: usize) -> ScanOutcome {
        let cancel = CancelToken::new();
        let options = ScanOptions {
            workers,
            queue_capacity: workers * 2,
        };

        scan(
            volume,
            &[PathBuf::from("R:\\")],
            &options,
            RunControl::new(&cancel, &NullProgress),
        )
        .unwrap()
    }

    /// True when the folder or one of its ancestors fails to list.
    fn is_hidden(folder: usize, parents: &[usize], failing: &HashSet<usize>) -> bool {
        let mut current = folder;

        loop {
            if failing.contains(&current) {
                return true;
            }

            if current == 0 {
                return false;
            }

            current = parents[current];
        }
    }

    /// The logical bytes the root must hold: reachable files, each key once.
    fn expected_total(files: &[PlacedFile], parents: &[usize], failing: &HashSet<usize>) -> u64 {
        let mut seen: HashSet<FileKey> = HashSet::new();

        files
            .iter()
            .filter(|file| !is_hidden(file.folder, parents, failing))
            .filter(|file| seen.insert(file.key))
            .map(|file| file.size)
            .sum()
    }

    fn root_total(outcome: &ScanOutcome) -> u64 {
        let root = outcome.tree.roots()[0];

        outcome.tree.node(root).unwrap().logical_size()
    }

    /// The generated trees with everything derived from them.
    struct Case {
        folders: Vec<PathBuf>,
        parents: Vec<usize>,
        files: Vec<PlacedFile>,
        failing: HashSet<usize>,
    } // End of struct Case.

    fn case(model: &Model) -> Case {
        let (folders, parents) = folder_paths(model);
        let files = place_files(model, &folders);
        let failing = failing_folders(model, folders.len());

        Case {
            folders,
            parents,
            files,
            failing,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn every_folder_holds_the_sum_of_its_children(model in model()) {
            let case = case(&model);
            let volume = build_volume(&case.folders, &case.files, &case.failing);
            let outcome = run_scan(&volume, 3);
            let tree = &outcome.tree;

            for id in tree.ids() {
                let node = tree.node(id).unwrap();

                if is_folder(node) {
                    for basis in [SizeBasis::Logical, SizeBasis::Allocated] {
                        let children: u64 = tree
                            .children(id)
                            .map(|child| charged_bytes(tree.node(child).unwrap(), basis))
                            .sum();
                        let own = match basis {
                            SizeBasis::Logical => node.logical_size(),
                            SizeBasis::Allocated => node.allocated_size(),
                        };

                        prop_assert_eq!(own, children);
                    }
                }
            }
        }

        #[test]
        fn each_file_key_is_charged_once_in_any_walk_order(
            model in model(),
            reverse_insertion in any::<bool>(),
        ) {
            let case = case(&model);
            let mut files_in_order = case.files.clone();

            if reverse_insertion {
                files_in_order.reverse();
            }

            let expected = expected_total(&case.files, &case.parents, &case.failing);
            let one_walker = run_scan(&build_volume(&case.folders, &case.files, &case.failing), 1);
            let many_walkers =
                run_scan(&build_volume(&case.folders, &files_in_order, &case.failing), 4);

            prop_assert_eq!(root_total(&one_walker), expected);
            prop_assert_eq!(root_total(&many_walkers), expected);

            for outcome in [&one_walker, &many_walkers] {
                let mut charged: HashMap<FileKey, u32> = HashMap::new();

                for id in outcome.tree.ids() {
                    let node = outcome.tree.node(id).unwrap();

                    if let Some(key) = outcome.tree.file_key(id) {
                        let count = charged.entry(key).or_insert(0);

                        if !is_charged_elsewhere(node) {
                            *count += 1;
                        }
                    }
                }

                prop_assert!(charged.values().all(|count| *count == 1), "{:?}", charged);
            }
        }

        #[test]
        fn no_cloud_only_file_is_ever_opened(model in model()) {
            let case = case(&model);
            let volume = build_volume(&case.folders, &case.files, &case.failing);
            let content = build_content(&case.files);
            let outcome = run_scan(&volume, 2);
            let cancel = CancelToken::new();
            let control = RunControl::new(&cancel, &NullProgress);
            let options = DuplicateOptions { min_size: 1, block_size: 2 };
            let probe = FakeProbe::new();
            let sources = ShortcutSources { reader: &content, probe: &probe };
            let cloud_paths: HashSet<&Path> = case
                .files
                .iter()
                .filter(|file| file.cloud)
                .map(|file| file.path.as_path())
                .collect();

            find_duplicates(&outcome.tree, &content, &options, control).unwrap();
            check_shortcuts(&outcome.tree, sources, control).unwrap();

            prop_assert!(content.refused_cloud().is_empty());
            prop_assert!(content.opened().iter().all(|path| !cloud_paths.contains(path.as_path())));
        }

        #[test]
        fn duplicate_groups_only_hold_equal_content(model in model(), block_size in 1_usize..5) {
            let case = case(&model);
            let volume = build_volume(&case.folders, &case.files, &case.failing);
            let content = build_content(&case.files);
            let outcome = run_scan(&volume, 2);
            let cancel = CancelToken::new();
            let options = DuplicateOptions { min_size: 1, block_size };
            let report = find_duplicates(
                &outcome.tree,
                &content,
                &options,
                RunControl::new(&cancel, &NullProgress),
            )
            .unwrap();
            let bytes_by_path: HashMap<&Path, &[u8]> = case
                .files
                .iter()
                .map(|file| (file.path.as_path(), file.content.as_slice()))
                .collect();
            let bytes_of = |node: NodeId| -> Vec<u8> {
                let path = outcome.tree.path(node).unwrap();

                bytes_by_path[path.as_path()].to_vec()
            };
            let mut grouped: HashMap<NodeId, usize> = HashMap::new();

            for (number, group) in report.groups.iter().enumerate() {
                let first = bytes_of(group.files[0]);

                prop_assert!(group.files.len() >= 2);

                for node in &group.files {
                    prop_assert_eq!(bytes_of(*node), first.clone());
                    prop_assert_eq!(u64::try_from(first.len()).unwrap(), group.size);
                    grouped.insert(*node, number);
                }
            }

            // Completeness: two readable, distinct files with equal bytes share a group.
            let candidates: Vec<NodeId> = outcome
                .tree
                .ids()
                .filter(|id| {
                    let node = outcome.tree.node(*id).unwrap();
                    let is_plain_file = node.kind() == candor_os::EntryKind::File;
                    let is_repeat = node.flags().contains(NodeFlags::CHARGED_ELSEWHERE);

                    is_plain_file && !is_repeat
                })
                .collect();

            for (position, left) in candidates.iter().enumerate() {
                for right in candidates.iter().skip(position + 1) {
                    let is_equal = bytes_of(*left) == bytes_of(*right);
                    let same_key = outcome.tree.file_key(*left).is_some()
                        && outcome.tree.file_key(*left) == outcome.tree.file_key(*right);

                    if is_equal && !same_key {
                        prop_assert_eq!(grouped.get(left), grouped.get(right));
                        prop_assert!(grouped.contains_key(left));
                    }
                }
            }
        }
    }
} // End of mod properties.
