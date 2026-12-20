//! The elevated helper's request handler and command catalogue, against fakes only: no UAC
//! prompt, nothing elevated, no real OS command and no real registry value. Paths live in a
//! Sandbox under `CANDOR_TEST_ROOT` and are only named, never written.

#![forbid(unsafe_code)]

#[cfg(test)]
mod elevation {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use candor_core::cleaning::{ExclusionList, ProtectedPaths};
    use candor_core::cleaning::{ItemId, PlanHash};
    use candor_core::elevation::catalogue::{
        DISK_CLEANUP_HANDLERS, DISK_CLEANUP_PROFILE, disk_cleanup_command, fixed_commands,
        is_allowed, shadow_storage_resize, state_flags_value_name,
    };
    use candor_core::elevation::handler::{
        HelperDeps, PeerCheck, SecurityWriter, StateFlagsStore, handle_request,
    };
    use candor_core::elevation::{
        ElevatedOperation, ElevatedOutcome, ElevatedRequest, MAX_REQUEST_BYTES, PROTOCOL_VERSION,
        RefusalReason, encode_request,
    };
    use candor_os::{
        CancelToken, CommandOutput, FileAttributes, FileId, FileIdentityInfo, FileKey, OsCommand,
        OsCommandRunner, OsError, OsErrorKind, OsOperation, OsTarget, SystemProgram, Timestamps,
        VolumeSerial,
    };
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::cleaning::{FakeIdentity, FakeKnownFolders, FakeRunner};

    /// Registry values per handler, in memory.
    #[derive(Debug, Default)]
    struct MemoryStateFlags {
        values: Mutex<BTreeMap<(String, String), u32>>,
        handlers: Vec<String>,
    } // End of struct MemoryStateFlags.

    impl MemoryStateFlags {
        fn with_handlers(names: &[&str]) -> Self {
            Self {
                values: Mutex::default(),
                handlers: names.iter().map(|name| (*name).to_owned()).collect(),
            }
        } // End of fn with_handlers.

        fn snapshot(&self) -> BTreeMap<(String, String), u32> {
            self.values.lock().unwrap().clone()
        } // End of fn snapshot.

        fn set(&self, handler: &str, value: u32) {
            let key = (handler.to_owned(), state_flags_value_name());

            self.values.lock().unwrap().insert(key, value);
        } // End of fn set.
    } // End of impl MemoryStateFlags.

    impl StateFlagsStore for MemoryStateFlags {
        fn handler_names(&self) -> Result<Vec<String>, OsError> {
            Ok(self.handlers.clone())
        } // End of fn handler_names.

        fn read(&self, handler: &str, value_name: &str) -> Result<Option<u32>, OsError> {
            let key = (handler.to_owned(), value_name.to_owned());

            Ok(self.values.lock().unwrap().get(&key).copied())
        } // End of fn read.

        fn write(&self, handler: &str, value_name: &str, value: u32) -> Result<(), OsError> {
            let key = (handler.to_owned(), value_name.to_owned());

            self.values.lock().unwrap().insert(key, value);
            Ok(())
        } // End of fn write.

        fn remove(&self, handler: &str, value_name: &str) -> Result<(), OsError> {
            let key = (handler.to_owned(), value_name.to_owned());

            self.values.lock().unwrap().remove(&key);
            Ok(())
        } // End of fn remove.
    } // End of impl StateFlagsStore for MemoryStateFlags.

    /// Records SDDL writes.
    #[derive(Debug, Default)]
    struct RecordingWriter {
        applied: Mutex<Vec<(PathBuf, FileKey, String)>>,
    } // End of struct RecordingWriter.

    impl SecurityWriter for RecordingWriter {
        fn apply_sddl(&self, path: &Path, key: FileKey, sddl: &str) -> Result<(), OsError> {
            self.applied
                .lock()
                .unwrap()
                .push((path.to_path_buf(), key, sddl.to_owned()));
            Ok(())
        } // End of fn apply_sddl.
    } // End of impl SecurityWriter for RecordingWriter.

    /// A runner that snapshots the state flags when Disk Cleanup runs.
    struct SnapshotRunner {
        inner: FakeRunner,
        store: Arc<MemoryStateFlags>,
        seen: Mutex<Vec<BTreeMap<(String, String), u32>>>,
    } // End of struct SnapshotRunner.

    impl OsCommandRunner for SnapshotRunner {
        fn run(&self, command: &OsCommand, cancel: &CancelToken) -> Result<CommandOutput, OsError> {
            self.seen.lock().unwrap().push(self.store.snapshot());
            self.inner.run(command, cancel)
        } // End of fn run.
    } // End of impl OsCommandRunner for SnapshotRunner.

    /// Everything a test needs, built over a sandbox root.
    struct World {
        sandbox: Sandbox,
        identity: FakeIdentity,
        exclusions: ExclusionList,
        protected: ProtectedPaths,
        runner: FakeRunner,
        store: Arc<MemoryStateFlags>,
        writer: RecordingWriter,
        cancel: CancelToken,
    } // End of struct World.

    impl World {
        fn new(name: &str) -> Self {
            let sandbox = Sandbox::new(name).unwrap();
            let folders = FakeKnownFolders::under(sandbox.path());
            let protected = ProtectedPaths::from_known_folders(&folders).unwrap();
            let handlers: Vec<&str> = DISK_CLEANUP_HANDLERS
                .iter()
                .map(|(_, handler)| *handler)
                .chain(["Temporary Files"])
                .collect();

            Self {
                sandbox,
                identity: FakeIdentity::default(),
                exclusions: ExclusionList::default(),
                protected,
                runner: FakeRunner::default(),
                store: Arc::new(MemoryStateFlags::with_handlers(&handlers)),
                writer: RecordingWriter::default(),
                cancel: CancelToken::new(),
            }
        } // End of fn new.

        fn deps(&self, peer: PeerCheck) -> HelperDeps<'_> {
            HelperDeps {
                identity: &self.identity,
                exclusions: &self.exclusions,
                protected: &self.protected,
                runner: &self.runner,
                state_flags: self.store.as_ref(),
                security: &self.writer,
                peer,
                cancel: &self.cancel,
            }
        } // End of fn deps.

        fn outcome(&self, bytes: &[u8]) -> ElevatedOutcome {
            handle_request(bytes, &self.deps(PeerCheck::Verified)).outcome
        } // End of fn outcome.

        fn user_file(&self, name: &str) -> PathBuf {
            self.sandbox
                .path()
                .join("Users")
                .join("me")
                .join("Documents")
                .join(name)
        } // End of fn user_file.
    } // End of impl World.

    fn plan_hash() -> PlanHash {
        PlanHash([7; 32])
    } // End of fn plan_hash.

    fn item() -> ItemId {
        ItemId(1)
    } // End of fn item.

    fn request(operation: ElevatedOperation) -> Vec<u8> {
        let request = ElevatedRequest {
            schema_version: PROTOCOL_VERSION,
            operation,
        };

        encode_request(&request).unwrap()
    } // End of fn request.

    fn mechanism(command: OsCommand) -> Vec<u8> {
        request(ElevatedOperation::RunOsMechanism {
            plan_hash: plan_hash(),
            item: item(),
            command,
        })
    } // End of fn mechanism.

    fn disk_cleanup(handlers: &[&str], profile: u16) -> Vec<u8> {
        request(ElevatedOperation::RunDiskCleanup {
            plan_hash: plan_hash(),
            item: item(),
            handlers: handlers.iter().map(|name| (*name).to_owned()).collect(),
            profile,
        })
    } // End of fn disk_cleanup.

    fn restore(path: &Path, key: FileKey) -> Vec<u8> {
        request(ElevatedOperation::RestoreSecurity {
            path: path.to_path_buf(),
            file_key: key,
            sddl: "O:BAD:(A;;FA;;;BA)".to_owned(),
        })
    } // End of fn restore.

    fn key(file: u128) -> FileKey {
        FileKey {
            volume: VolumeSerial(0xABCD),
            file: FileId(file),
        }
    } // End of fn key.

    fn identity(path: &Path, file: u128) -> FileIdentityInfo {
        FileIdentityInfo {
            key: key(file),
            final_path: path.to_path_buf(),
            link_count: 1,
            attributes: FileAttributes(FileAttributes::ARCHIVE),
            reparse_tag: None,
            logical_size: 10,
            allocated_size: Some(4096),
            times: Timestamps::default(),
        }
    } // End of fn identity.

    fn refusal(outcome: &ElevatedOutcome) -> Option<RefusalReason> {
        match outcome {
            ElevatedOutcome::Refused { reason } => Some(*reason),
            _ => None,
        }
    } // End of fn refusal.

    /// Every way to change one fixed entry: each argument edited, one dropped, one added, and
    /// the program swapped.
    fn mutations(command: &OsCommand) -> Vec<OsCommand> {
        let mut changed: Vec<OsCommand> = Vec::new();

        for index in 0..command.args.len() {
            let mut edited = command.clone();
            let mut text = edited.args[index].clone();

            text.push("x");
            edited.args[index] = text;
            changed.push(edited);

            let mut upper = command.clone();
            upper.args[index] = OsString::from(upper.args[index].to_string_lossy().to_uppercase());
            if upper != *command {
                changed.push(upper);
            }

            let mut dropped = command.clone();
            dropped.args.remove(index);
            changed.push(dropped);
        }

        let mut added = command.clone();
        added.args.push(OsString::from("/Quiet"));
        changed.push(added);

        let other_program = if command.program == SystemProgram::Dism {
            SystemProgram::Powercfg
        } else {
            SystemProgram::Dism
        };
        changed.push(OsCommand {
            program: other_program,
            args: command.args.clone(),
        });
        changed
    } // End of fn mutations.

    #[test]
    fn catalogue_accepts_exact_entries_only() {
        for entry in fixed_commands() {
            assert!(is_allowed(&entry), "{entry:?}");

            for changed in mutations(&entry) {
                let is_another_entry = fixed_commands().contains(&changed);

                assert!(
                    is_another_entry || !is_allowed(&changed),
                    "a changed command was allowed: {changed:?}"
                );
            }
        }
    } // End of fn catalogue_accepts_exact_entries_only.

    #[test]
    fn catalogue_validates_the_shadow_storage_resize() {
        let resize = shadow_storage_resize('D', 'D', "10GB").unwrap();

        assert!(is_allowed(&resize));
        for changed in mutations(&resize) {
            assert!(!is_allowed(&changed), "{changed:?}");
        }

        for bad in [
            [
                "resize",
                "shadowstorage",
                "/For=C:",
                "/On=C:",
                "/MaxSize=UNBOUNDED",
            ],
            [
                "resize",
                "shadowstorage",
                "/For=C:\\",
                "/On=C:",
                "/MaxSize=1GB",
            ],
            [
                "resize",
                "shadowstorage",
                "/For=CC:",
                "/On=C:",
                "/MaxSize=1GB",
            ],
            [
                "resize",
                "shadowstorage",
                "/For=C:",
                "/On=C:",
                "/MaxSize=1GB&x",
            ],
            ["delete", "shadows", "/For=C:", "/On=C:", "/MaxSize=1GB"],
        ] {
            let command = OsCommand {
                program: SystemProgram::Vssadmin,
                args: bad.iter().map(OsString::from).collect(),
            };

            assert!(!is_allowed(&command), "{command:?}");
        }
    } // End of fn catalogue_validates_the_shadow_storage_resize.

    #[test]
    fn wrong_peer_is_refused_before_anything_runs() {
        let world = World::new("elevation-wrong-peer");
        let bytes = mechanism(disk_cleanup_command());
        let response = handle_request(&bytes, &world.deps(PeerCheck::WrongPeer));

        assert_eq!(refusal(&response.outcome), Some(RefusalReason::WrongClient));
        assert!(world.runner.ran().is_empty());
    } // End of fn wrong_peer_is_refused_before_anything_runs.

    #[test]
    fn oversized_request_is_refused_before_parsing() {
        let world = World::new("elevation-oversized");
        let mut bytes = mechanism(disk_cleanup_command());

        bytes.resize(MAX_REQUEST_BYTES + 1, b' ');
        assert_eq!(
            refusal(&world.outcome(&bytes)),
            Some(RefusalReason::Oversized)
        );
        assert!(world.runner.ran().is_empty());
    } // End of fn oversized_request_is_refused_before_parsing.

    #[test]
    fn unknown_operation_and_unknown_fields_are_refused() {
        let world = World::new("elevation-unknown-op");
        let unknown_op: &[u8] = br#"{"schema_version":1,"operation":{"op":"format-disk"}}"#;
        let extra_field: &[u8] =
            br#"{"schema_version":1,"extra":true,"operation":{"op":"format-disk"}}"#;
        let not_json: &[u8] = b"\xff\xfe";

        for bytes in [unknown_op, extra_field, not_json] {
            assert_eq!(
                refusal(&world.outcome(bytes)),
                Some(RefusalReason::UnknownOperation)
            );
        }
        assert!(world.runner.ran().is_empty());
    } // End of fn unknown_operation_and_unknown_fields_are_refused.

    #[test]
    fn another_protocol_version_is_refused() {
        let world = World::new("elevation-version");
        let text = String::from_utf8(mechanism(disk_cleanup_command())).unwrap();
        let other = text.replacen(
            &format!("\"schema_version\":{PROTOCOL_VERSION}"),
            "\"schema_version\":99",
            1,
        );

        assert_eq!(
            refusal(&world.outcome(other.as_bytes())),
            Some(RefusalReason::BadSchemaVersion)
        );
    } // End of fn another_protocol_version_is_refused.

    #[test]
    fn catalogue_command_runs_with_its_exact_arguments() {
        let world = World::new("elevation-run");
        let command = fixed_commands()[0].clone();

        world.runner.script(
            &command,
            CommandOutput {
                exit_code: 0,
                stdout: b"analysis".to_vec(),
                stderr: Vec::new(),
            },
        );

        let outcome = world.outcome(&mechanism(command.clone()));

        assert_eq!(
            outcome,
            ElevatedOutcome::Done {
                exit_code: Some(0),
                stdout: b"analysis".to_vec(),
            }
        );
        assert_eq!(world.runner.ran(), vec![command]);
    } // End of fn catalogue_command_runs_with_its_exact_arguments.

    #[test]
    fn command_outside_the_catalogue_is_refused() {
        let world = World::new("elevation-not-in-catalogue");
        let command = OsCommand {
            program: SystemProgram::Vssadmin,
            args: vec![OsString::from("delete"), OsString::from("shadows")],
        };

        assert_eq!(
            refusal(&world.outcome(&mechanism(command))),
            Some(RefusalReason::CommandNotInCatalogue)
        );
        assert!(world.runner.ran().is_empty());
    } // End of fn command_outside_the_catalogue_is_refused.

    #[test]
    fn disk_cleanup_selects_only_confirmed_handlers_then_restores() {
        let world = World::new("elevation-sagerun");
        let store = Arc::clone(&world.store);

        store.set("Temporary Files", 2);
        store.set("Thumbnail Cache", 0);

        let before = store.snapshot();
        let runner = SnapshotRunner {
            inner: FakeRunner::default(),
            store: Arc::clone(&store),
            seen: Mutex::default(),
        };
        let deps = HelperDeps {
            runner: &runner,
            ..world.deps(PeerCheck::Verified)
        };
        let bytes = disk_cleanup(&["Update Cleanup", "Thumbnail Cache"], DISK_CLEANUP_PROFILE);
        let outcome = handle_request(&bytes, &deps).outcome;

        assert!(matches!(
            outcome,
            ElevatedOutcome::Done {
                exit_code: Some(0),
                ..
            }
        ));
        assert_eq!(runner.inner.ran(), vec![disk_cleanup_command()]);

        let during = runner.seen.lock().unwrap()[0].clone();
        let selected: Vec<&str> = during
            .iter()
            .filter(|(_, value)| **value == 2)
            .map(|((handler, _), _)| handler.as_str())
            .collect();

        assert_eq!(selected, vec!["Thumbnail Cache", "Update Cleanup"]);
        assert_eq!(during.len(), 2, "other handlers were cleared: {during:?}");
        assert_eq!(store.snapshot(), before, "old values restored");
    } // End of fn disk_cleanup_selects_only_confirmed_handlers_then_restores.

    #[test]
    fn disk_cleanup_refuses_other_profiles_and_handlers() {
        let world = World::new("elevation-sagerun-refused");

        for bytes in [
            disk_cleanup(&["Update Cleanup"], 1),
            disk_cleanup(&["Temporary Files"], DISK_CLEANUP_PROFILE),
            disk_cleanup(&[], DISK_CLEANUP_PROFILE),
            disk_cleanup(&["Update Cleanup", "Update Cleanup"], DISK_CLEANUP_PROFILE),
            disk_cleanup(&["update cleanup"], DISK_CLEANUP_PROFILE),
        ] {
            assert_eq!(
                refusal(&world.outcome(&bytes)),
                Some(RefusalReason::CommandNotInCatalogue)
            );
        }
        assert!(world.runner.ran().is_empty());
        assert!(world.store.snapshot().is_empty());
    } // End of fn disk_cleanup_refuses_other_profiles_and_handlers.

    #[test]
    fn disk_cleanup_refuses_an_excluded_rule() {
        let mut world = World::new("elevation-sagerun-excluded");

        world.exclusions = ExclusionList::from_toml(
            "schema_version = 1\n[[rule]]\nid = \"win.cleanmgr.thumbnail-cache\"\n",
        )
        .unwrap();

        let bytes = disk_cleanup(&["Update Cleanup", "Thumbnail Cache"], DISK_CLEANUP_PROFILE);

        assert_eq!(
            refusal(&world.outcome(&bytes)),
            Some(RefusalReason::Excluded)
        );
        assert!(world.runner.ran().is_empty());
    } // End of fn disk_cleanup_refuses_an_excluded_rule.

    #[test]
    fn restore_security_acts_only_on_a_matching_key() {
        let world = World::new("elevation-restore");
        let path = world.user_file("report.docx");

        world.identity.set(path.clone(), identity(&path, 7));

        assert_eq!(
            refusal(&world.outcome(&restore(&path, key(8)))),
            Some(RefusalReason::FileKeyMismatch)
        );
        assert!(world.writer.applied.lock().unwrap().is_empty());

        let outcome = world.outcome(&restore(&path, key(7)));

        assert!(matches!(
            outcome,
            ElevatedOutcome::Done {
                exit_code: None,
                ..
            }
        ));
        assert_eq!(world.writer.applied.lock().unwrap()[0].0, path);
    } // End of fn restore_security_acts_only_on_a_matching_key.

    #[test]
    fn restore_security_refuses_protected_targets() {
        let world = World::new("elevation-restore-protected");
        let system_file = world
            .sandbox
            .path()
            .join("Windows")
            .join("System32")
            .join("x.dll");
        let user_path = world.user_file("link.docx");

        world
            .identity
            .set(system_file.clone(), identity(&system_file, 1));
        // A user path whose final path (a parent junction resolved) lands in a protected area.
        world
            .identity
            .set(user_path.clone(), identity(&system_file, 2));

        assert_eq!(
            refusal(&world.outcome(&restore(&system_file, key(1)))),
            Some(RefusalReason::Protected)
        );
        assert_eq!(
            refusal(&world.outcome(&restore(&user_path, key(2)))),
            Some(RefusalReason::Protected)
        );
        assert!(world.writer.applied.lock().unwrap().is_empty());
    } // End of fn restore_security_refuses_protected_targets.

    #[test]
    fn restore_security_refuses_excluded_targets() {
        let mut world = World::new("elevation-restore-excluded");
        let path = world.user_file("keep.docx");
        let text = format!(
            "schema_version = 1\n[[path]]\npath = {:?}\nscope = \"exact\"\n",
            path.to_string_lossy()
        );

        world.exclusions = ExclusionList::from_toml(&text).unwrap();
        world.identity.set(path.clone(), identity(&path, 3));

        assert_eq!(
            refusal(&world.outcome(&restore(&path, key(3)))),
            Some(RefusalReason::Excluded)
        );
        assert!(world.writer.applied.lock().unwrap().is_empty());
    } // End of fn restore_security_refuses_excluded_targets.

    #[test]
    fn restore_security_of_a_missing_file_fails_without_acting() {
        let world = World::new("elevation-restore-missing");
        let path = world.user_file("gone.docx");
        let outcome = world.outcome(&restore(&path, key(1)));

        assert!(matches!(outcome, ElevatedOutcome::Failed { .. }));
        assert!(world.writer.applied.lock().unwrap().is_empty());
    } // End of fn restore_security_of_a_missing_file_fails_without_acting.

    #[test]
    fn a_failed_restore_of_state_flags_is_reported() {
        /// A store whose writes fail after the run.
        struct FailingStore;

        impl StateFlagsStore for FailingStore {
            fn handler_names(&self) -> Result<Vec<String>, OsError> {
                Ok(vec!["Update Cleanup".to_owned()])
            }

            fn read(&self, _: &str, _: &str) -> Result<Option<u32>, OsError> {
                Ok(None)
            }

            fn write(&self, _: &str, _: &str, _: u32) -> Result<(), OsError> {
                Ok(())
            }

            fn remove(&self, _: &str, _: &str) -> Result<(), OsError> {
                Err(OsError::new(
                    OsOperation::RunCommand,
                    OsTarget::System,
                    OsErrorKind::AccessDenied,
                ))
            }
        }

        let world = World::new("elevation-restore-fails");
        let deps = HelperDeps {
            state_flags: &FailingStore,
            ..world.deps(PeerCheck::Verified)
        };
        let bytes = disk_cleanup(&["Update Cleanup"], DISK_CLEANUP_PROFILE);

        let outcome = handle_request(&bytes, &deps).outcome;

        assert!(
            matches!(outcome, ElevatedOutcome::Failed { .. }),
            "{outcome:?}"
        );
    } // End of fn a_failed_restore_of_state_flags_is_reported.
} // End of mod elevation.
