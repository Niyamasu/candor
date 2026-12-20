//! Phase 3 elevated operations against fakes only: protocol round trips and refusals, the
//! helper's drift re-check for service start types and task states, boot events, and the
//! catalogue entries for `chkdsk /scan`, `Optimize-Volume` and the restore point. No UAC
//! prompt, nothing elevated, no real service, task or OS command.

#![forbid(unsafe_code)]

#[cfg(test)]
mod care_elevation {
    use std::ffi::OsString;
    use std::path::Path;

    use candor_core::care::restore_point_command;
    use candor_core::cleaning::{ExclusionList, ItemId, PlanHash, ProtectedPaths};
    use candor_core::elevation::catalogue::{
        OptimizeMode, chkdsk_scan, is_allowed, optimize_volume,
    };
    use candor_core::elevation::handler::{
        CareStores, HelperDeps, PeerCheck, SecurityWriter, StateFlagsStore, handle_request,
        handle_request_with_care,
    };
    use candor_core::elevation::protocol::{
        MAX_BOOT_EVENTS_JSON_BYTES, boot_events_request, decode_boot_events, encode_boot_events,
    };
    use candor_core::elevation::{
        ElevatedOperation, ElevatedOutcome, ElevatedRequest, PROTOCOL_VERSION, ProtocolError,
        RefusalReason, decode_request, encode_request,
    };
    use candor_os::{
        BootEvent, CancelToken, FileKey, FileTime, OsCommand, OsError, ScheduledTaskInfo,
        ServiceEntry, ServiceRunState, ServiceStartConfig, ServiceStartType, SystemProgram,
        TaskPath, TaskState, ToMessage, WideText,
    };
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::{
        FakeIdentity, FakeKnownFolders, FakeRunner, FakeServiceStore, FakeStartupStore,
        FakeTaskStore,
    };

    /// No Disk Cleanup handlers (not exercised here).
    struct NoStateFlags;

    impl StateFlagsStore for NoStateFlags {
        fn handler_names(&self) -> Result<Vec<String>, OsError> {
            Ok(Vec::new())
        }

        fn read(&self, _: &str, _: &str) -> Result<Option<u32>, OsError> {
            Ok(None)
        }

        fn write(&self, _: &str, _: &str, _: u32) -> Result<(), OsError> {
            Ok(())
        }

        fn remove(&self, _: &str, _: &str) -> Result<(), OsError> {
            Ok(())
        }
    } // End of impl StateFlagsStore for NoStateFlags.

    /// Never called here.
    struct NoSecurity;

    impl SecurityWriter for NoSecurity {
        fn apply_sddl(&self, _: &Path, _: FileKey, _: &str) -> Result<(), OsError> {
            Ok(())
        }
    } // End of impl SecurityWriter for NoSecurity.

    /// The helper's world over a sandbox: fakes for every store.
    struct World {
        _sandbox: Sandbox,
        identity: FakeIdentity,
        exclusions: ExclusionList,
        protected: ProtectedPaths,
        runner: FakeRunner,
        services: FakeServiceStore,
        tasks: FakeTaskStore,
        startup: FakeStartupStore,
        cancel: CancelToken,
    } // End of struct World.

    impl World {
        fn new(name: &str) -> Self {
            let sandbox = Sandbox::new(name).unwrap();
            let folders = FakeKnownFolders::under(sandbox.path());
            let protected = ProtectedPaths::from_known_folders(&folders).unwrap();

            Self {
                _sandbox: sandbox,
                identity: FakeIdentity::default(),
                exclusions: ExclusionList::default(),
                protected,
                runner: FakeRunner::default(),
                services: FakeServiceStore::new().as_admin().with_service(service()),
                tasks: FakeTaskStore::new().with_task(task()),
                startup: FakeStartupStore::new().with_boot_events(boot_events(3)),
                cancel: CancelToken::new(),
            }
        } // End of fn new.

        fn outcome(&self, operation: ElevatedOperation) -> ElevatedOutcome {
            let deps = HelperDeps {
                identity: &self.identity,
                exclusions: &self.exclusions,
                protected: &self.protected,
                runner: &self.runner,
                state_flags: &NoStateFlags,
                security: &NoSecurity,
                peer: PeerCheck::Verified,
                cancel: &self.cancel,
            };
            let care = CareStores {
                services: &self.services,
                tasks: &self.tasks,
                startup: &self.startup,
            };

            handle_request_with_care(&bytes(operation), &deps, Some(&care)).outcome
        } // End of fn outcome.
    } // End of impl World.

    fn bytes(operation: ElevatedOperation) -> Vec<u8> {
        encode_request(&ElevatedRequest {
            schema_version: PROTOCOL_VERSION,
            operation,
        })
        .unwrap()
    } // End of fn bytes.

    fn config(start_type: ServiceStartType, delayed_auto_start: bool) -> ServiceStartConfig {
        ServiceStartConfig {
            start_type,
            delayed_auto_start,
        }
    } // End of fn config.

    fn service() -> ServiceEntry {
        ServiceEntry {
            name: WideText::from("CandorTestService"),
            display_name: WideText::from("Candor test service"),
            binary_path: None,
            start: config(ServiceStartType::Auto, true),
            state: ServiceRunState::Running,
        }
    } // End of fn service.

    fn task_path() -> TaskPath {
        TaskPath(WideText::from("\\Microsoft\\Windows\\CandorTest\\Probe"))
    } // End of fn task_path.

    fn task() -> ScheduledTaskInfo {
        ScheduledTaskInfo {
            path: task_path(),
            state: TaskState::Enabled,
            hidden: false,
            author: None,
            actions: Vec::new(),
            triggers: Vec::new(),
        }
    } // End of fn task.

    fn boot_events(count: u64) -> Vec<BootEvent> {
        (0..count)
            .map(|index| BootEvent {
                event_id: 100,
                time: FileTime(1_000 - index),
                boot_time_ms: Some(20_000 + index),
                main_path_ms: Some(12_000),
                post_boot_ms: Some(8_000),
                item_name: Some("x".repeat(200)),
                item_friendly_name: None,
                degradation_ms: None,
            })
            .collect()
    } // End of fn boot_events.

    fn set_service(expected: ServiceStartConfig, new: ServiceStartConfig) -> ElevatedOperation {
        ElevatedOperation::SetServiceStart {
            plan_hash: PlanHash([7; 32]),
            item: ItemId(3),
            service: WideText::from("CandorTestService"),
            expected,
            new,
        }
    } // End of fn set_service.

    fn set_task(expected: TaskState, new: TaskState) -> ElevatedOperation {
        ElevatedOperation::SetTaskState {
            plan_hash: PlanHash([7; 32]),
            item: ItemId(4),
            task: task_path(),
            expected,
            new,
        }
    } // End of fn set_task.

    fn refusal(outcome: &ElevatedOutcome) -> Option<RefusalReason> {
        match outcome {
            ElevatedOutcome::Refused { reason } => Some(*reason),
            _ => None,
        }
    } // End of fn refusal.

    #[test]
    fn care_operations_round_trip_exactly() {
        let odd_name = WideText::from_units(vec![0x0053, 0xD800, 0x0076]);
        let operations = [
            ElevatedOperation::SetServiceStart {
                plan_hash: PlanHash([1; 32]),
                item: ItemId(9),
                service: odd_name,
                expected: config(ServiceStartType::Auto, true),
                new: config(ServiceStartType::Disabled, false),
            },
            set_task(TaskState::Enabled, TaskState::Disabled),
            ElevatedOperation::ReadBootEvents { max_events: 50 },
        ];

        for operation in operations {
            let request = ElevatedRequest {
                schema_version: PROTOCOL_VERSION,
                operation,
            };
            let encoded = encode_request(&request).unwrap();

            assert_eq!(decode_request(&encoded).unwrap(), request);
        } // End of for operation.
    } // End of fn care_operations_round_trip_exactly.

    #[test]
    fn unknown_operations_and_fields_are_refused() {
        let unknown: &[u8] = br#"{"schema_version":1,"operation":{"op":"set-registry-value"}}"#;
        let extra_field: &[u8] = br#"{"schema_version":1,"operation":{"op":"read-boot-events","max_events":5,"also":1}}"#;
        let nested_extra: Vec<u8> = {
            let text = String::from_utf8(bytes(set_service(
                config(ServiceStartType::Auto, false),
                config(ServiceStartType::Disabled, false),
            )))
            .unwrap();

            text.replacen(
                "\"delayed_auto_start\":false}",
                "\"delayed_auto_start\":false,\"error_control\":3}",
                1,
            )
            .into_bytes()
        };

        for request in [unknown, extra_field, nested_extra.as_slice()] {
            assert!(
                matches!(decode_request(request), Err(ProtocolError::Invalid(_))),
                "{}",
                String::from_utf8_lossy(request)
            );
        } // End of for request.
    } // End of fn unknown_operations_and_fields_are_refused.

    #[test]
    fn a_helper_without_care_stores_refuses_care_operations() {
        let world = World::new("care-elevation-no-stores");
        let deps = HelperDeps {
            identity: &world.identity,
            exclusions: &world.exclusions,
            protected: &world.protected,
            runner: &world.runner,
            state_flags: &NoStateFlags,
            security: &NoSecurity,
            peer: PeerCheck::Verified,
            cancel: &world.cancel,
        };
        let request = bytes(set_task(TaskState::Enabled, TaskState::Disabled));
        let outcome = handle_request(&request, &deps).outcome;

        assert_eq!(refusal(&outcome), Some(RefusalReason::UnknownOperation));
        assert!(world.tasks.changes().is_empty());
    } // End of fn a_helper_without_care_stores_refuses_care_operations.

    #[test]
    fn service_start_is_written_only_while_it_is_the_expected_value() {
        let world = World::new("care-elevation-service");
        let current = config(ServiceStartType::Auto, true);
        let disabled = config(ServiceStartType::Disabled, false);
        let drifted = world.outcome(set_service(
            config(ServiceStartType::Demand, false),
            disabled,
        ));

        assert_eq!(refusal(&drifted), Some(RefusalReason::Drifted));
        assert!(world.services.changes().is_empty());

        let done = world.outcome(set_service(current, disabled));

        assert!(matches!(done, ElevatedOutcome::Done { .. }), "{done:?}");
        assert_eq!(
            world.services.changes(),
            vec![(WideText::from("CandorTestService"), disabled)]
        );
    } // End of fn service_start_is_written_only_while_it_is_the_expected_value.

    #[test]
    fn a_boot_or_system_driver_start_type_is_never_changed() {
        let world = World::new("care-elevation-driver");
        let disabled = config(ServiceStartType::Disabled, false);
        let boot_driver = ServiceEntry {
            name: WideText::from("disk"),
            start: config(ServiceStartType::Boot, false),
            ..service()
        };
        let services = FakeServiceStore::new().as_admin().with_service(boot_driver);
        let world = World { services, ..world };
        let named_boot = world.outcome(ElevatedOperation::SetServiceStart {
            plan_hash: PlanHash([7; 32]),
            item: ItemId(3),
            service: WideText::from("disk"),
            expected: config(ServiceStartType::Boot, false),
            new: disabled,
        });
        let hidden_boot = world.outcome(ElevatedOperation::SetServiceStart {
            plan_hash: PlanHash([7; 32]),
            item: ItemId(3),
            service: WideText::from("disk"),
            expected: config(ServiceStartType::Demand, false),
            new: disabled,
        });

        assert_eq!(refusal(&named_boot), Some(RefusalReason::OutOfRange));
        assert_eq!(refusal(&hidden_boot), Some(RefusalReason::OutOfRange));
        assert!(world.services.changes().is_empty());
    } // End of fn a_boot_or_system_driver_start_type_is_never_changed.

    #[test]
    fn a_win32_service_start_type_still_changes() {
        let world = World::new("care-elevation-win32");
        let manual = config(ServiceStartType::Demand, false);
        let done = world.outcome(set_service(config(ServiceStartType::Auto, true), manual));

        assert!(matches!(done, ElevatedOutcome::Done { .. }), "{done:?}");
        assert_eq!(
            world.services.changes(),
            vec![(WideText::from("CandorTestService"), manual)]
        );
    } // End of fn a_win32_service_start_type_still_changes.

    #[test]
    fn task_state_is_written_only_while_it_is_the_expected_value() {
        let world = World::new("care-elevation-task");

        world
            .tasks
            .set_externally(&task_path(), TaskState::Disabled);

        let drifted = world.outcome(set_task(TaskState::Enabled, TaskState::Disabled));

        assert_eq!(refusal(&drifted), Some(RefusalReason::Drifted));
        assert!(world.tasks.changes().is_empty());

        let done = world.outcome(set_task(TaskState::Disabled, TaskState::Enabled));

        assert!(matches!(done, ElevatedOutcome::Done { .. }), "{done:?}");
        assert_eq!(
            world.tasks.changes(),
            vec![(task_path(), TaskState::Enabled)]
        );
    } // End of fn task_state_is_written_only_while_it_is_the_expected_value.

    #[test]
    fn names_paths_and_counts_outside_their_limits_are_refused() {
        let world = World::new("care-elevation-limits");
        let long_name = WideText::from_units(vec![0x0041; 257]);
        let long_service = ElevatedOperation::SetServiceStart {
            plan_hash: PlanHash([7; 32]),
            item: ItemId(3),
            service: long_name,
            expected: config(ServiceStartType::Auto, true),
            new: config(ServiceStartType::Disabled, false),
        };
        let empty_task = ElevatedOperation::SetTaskState {
            plan_hash: PlanHash([7; 32]),
            item: ItemId(4),
            task: TaskPath(WideText::from("")),
            expected: TaskState::Enabled,
            new: TaskState::Disabled,
        };

        for operation in [
            long_service,
            empty_task,
            ElevatedOperation::ReadBootEvents { max_events: 0 },
            ElevatedOperation::ReadBootEvents { max_events: 513 },
        ] {
            let outcome = world.outcome(operation);

            assert_eq!(refusal(&outcome), Some(RefusalReason::OutOfRange));
        } // End of for operation.

        assert!(world.services.changes().is_empty());
        assert!(world.tasks.changes().is_empty());
    } // End of fn names_paths_and_counts_outside_their_limits_are_refused.

    #[test]
    fn boot_events_come_back_as_bounded_json() {
        let world = World::new("care-elevation-boot");
        let request = boot_events_request(10_000);
        let outcome = world.outcome(request.operation.clone());
        let ElevatedOutcome::Done { stdout, .. } = outcome else {
            panic!("not done: {outcome:?}");
        };

        assert_eq!(
            request.operation,
            ElevatedOperation::ReadBootEvents { max_events: 512 }
        );
        assert_eq!(decode_boot_events(&stdout).unwrap(), boot_events(3));

        let many: Vec<BootEvent> = boot_events(512);
        let encoded = encode_boot_events(&many).unwrap();
        let decoded = decode_boot_events(&encoded).unwrap();

        assert!(encoded.len() <= MAX_BOOT_EVENTS_JSON_BYTES);
        assert!(!decoded.is_empty());
        assert_eq!(decoded.as_slice(), many.get(..decoded.len()).unwrap());
    } // End of fn boot_events_come_back_as_bounded_json.

    #[test]
    fn drift_refusal_renders_its_own_message() {
        let message = ProtocolError::Refused(RefusalReason::Drifted).to_message();

        assert_eq!(message.id(), "elevated-error-refused-drifted");
    } // End of fn drift_refusal_renders_its_own_message.

    #[test]
    fn catalogue_accepts_maintenance_commands_for_one_valid_drive_only() {
        let allowed = [
            chkdsk_scan('D').unwrap(),
            optimize_volume('D', OptimizeMode::Retrim).unwrap(),
            optimize_volume('D', OptimizeMode::Defrag).unwrap(),
            optimize_volume('D', OptimizeMode::AnalyzeOnly).unwrap(),
            restore_point_command(),
        ];
        let other_drives: Vec<OsCommand> = ["d:", "D", "D:\\", "CD:", "\\\\host\\C$", "1:"]
            .into_iter()
            .map(|drive| OsCommand {
                program: SystemProgram::Chkdsk,
                args: vec![OsString::from(drive), OsString::from("/scan")],
            })
            .collect();
        let other_scripts: Vec<OsCommand> = [
            "Optimize-Volume -DriveLetter d",
            "Optimize-Volume -DriveLetter DE",
            "Optimize-Volume -DriveLetter D",
            "Optimize-Volume -DriveLetter D -Defrag -ReTrim",
            "Optimize-Volume -DriveLetter D -retrim",
            "Checkpoint-Computer -Description 'x' -RestorePointType 'MODIFY_SETTINGS'",
        ]
        .into_iter()
        .map(|script| OsCommand {
            program: SystemProgram::WindowsPowerShell,
            args: ["-NoProfile", "-NonInteractive", "-Command", script]
                .into_iter()
                .map(OsString::from)
                .collect(),
        })
        .collect();

        for command in allowed {
            assert!(is_allowed(&command), "{command:?}");
        } // End of for command.

        for command in other_drives.iter().chain(&other_scripts) {
            assert!(!is_allowed(command), "{command:?}");
        } // End of for command.

        assert!(chkdsk_scan('c').is_none());
        assert!(optimize_volume('?', OptimizeMode::AnalyzeOnly).is_none());
    } // End of fn catalogue_accepts_maintenance_commands_for_one_valid_drive_only.
} // End of mod care_elevation.
