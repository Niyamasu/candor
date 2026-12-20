//! Phase 3 care executor against fakes only: the restore-point offer and its order, the
//! disable -> history -> undo flow, drift, admin routes, guards, uninstall measurements, the
//! history tables, and the undo properties (exact previous bytes; drift never overwritten).
//! The "helper" is an in-process loopback that runs the real request handler over the same
//! fakes: no UAC prompt, nothing elevated, no real registry, service, task or OS command. Every
//! history database lives in a `candor_testkit::Sandbox` under `CANDOR_TEST_ROOT`.

#![forbid(unsafe_code)]

#[cfg(test)]
mod care_executor {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use candor_core::audit::{AuditAction, AuditRecord, MemoryAuditSink};
    use candor_core::care::{
        AdminConsent, CARE_PLAN_SCHEMA_VERSION, CareAction, CareDeps, CareItem, CareOutcome,
        CarePlan, CarePlanKind, CareRefusal, CareSummary, ChangeRecord, ChangeStatus,
        ConfirmedCarePlan, ElevationNeed, RESTORE_POINT_INTERVAL_TICKS, RestorePointChoice,
        RestorePointOffer, RestorePointOutcome, RestorePointReport, ValueReaders, care_plan_hash,
        decide_offer, dry_run, execute, reconcile_pending, restore_point_command,
    };
    use candor_core::cleaning::{
        ConfirmChannel, ExclusionList, ItemId, PlanHash, PlanId, ProtectedPaths,
    };
    use candor_core::elevation::catalogue::chkdsk_scan;
    use candor_core::elevation::handler::{
        CareStores, HelperDeps, PeerCheck, SecurityWriter, StateFlagsStore,
        handle_request_with_care,
    };
    use candor_core::elevation::{ElevatedOperation, decode_request, encode_response};
    use candor_core::history::{HistoryFilter, HistoryKind, HistoryStore};
    use candor_os::{
        ApprovedKind, ApprovedSlot, CancelToken, CommandOutput, Elevation, FileKey, FileTime,
        FreeSpace, Message, OsCommand, OsError, OwnTaskSpec, ScheduledTaskInfo, ServiceEntry,
        ServiceRunState, ServiceStartConfig, ServiceStartType, StartupScope, TaskListing, TaskPath,
        TaskState, TaskStore, UninstallCommand, WideText,
    };
    use candor_rules::RiskLevel;
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::{
        FakeFreeSpace, FakeIdentity, FakeInstalledSoftware, FakeKnownFolders, FakeRunner,
        FakeServiceStore, FakeStartupStore, FakeTaskStore,
    };
    use proptest::prelude::*;

    /// "Now" for every run: far past the first 24 hours.
    const NOW: u64 = RESTORE_POINT_INTERVAL_TICKS * 100;

    /// Task Manager's "enabled" value.
    const ENABLED: [u8; 12] = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// A "disabled" value with a FILETIME.
    const DISABLED: [u8; 12] = [3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

    // ----- fakes of the helper side -----

    /// No Disk Cleanup handlers.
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

    /// The helper's (administrator's) view of the shared task fake: its writes bypass the
    /// standard user's access denial.
    struct AdminTasks<'a>(&'a FakeTaskStore);

    impl TaskStore for AdminTasks<'_> {
        fn tasks(&self, cancel: &CancelToken) -> Result<TaskListing, OsError> {
            self.0.tasks(cancel)
        }

        fn state(&self, path: &TaskPath) -> Result<TaskState, OsError> {
            self.0.state(path)
        }

        fn set_state(&self, path: &TaskPath, state: TaskState) -> Result<(), OsError> {
            self.0.set_externally(path, state);
            Ok(())
        }

        fn register_own(&self, spec: &OwnTaskSpec) -> Result<(), OsError> {
            self.0.register_own(spec)
        }

        fn delete_own(&self, path: &TaskPath) -> Result<(), OsError> {
            self.0.delete_own(path)
        }
    } // End of impl TaskStore for AdminTasks.

    /// Everything one test uses.
    struct World {
        sandbox: Sandbox,
        startup: FakeStartupStore,
        services: FakeServiceStore,
        tasks: FakeTaskStore,
        software: FakeInstalledSoftware,
        runner: FakeRunner,
        helper_runner: FakeRunner,
        free_space: FakeFreeSpace,
        identity: FakeIdentity,
        exclusions: ExclusionList,
        protected: ProtectedPaths,
        /// Every operation the loopback helper received, in order.
        helper_log: Mutex<Vec<ElevatedOperation>>,
    } // End of struct World.

    /// The in-process "helper": the real handler over the world's fakes.
    struct Loopback<'w>(&'w World);

    impl Elevation for Loopback<'_> {
        fn is_elevated(&self) -> Result<bool, OsError> {
            Ok(false)
        }

        fn run_elevated(&self, request: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, OsError> {
            let world: &World = self.0;
            let operation = decode_request(request).unwrap().operation;

            world.helper_log.lock().unwrap().push(operation);

            let deps = HelperDeps {
                identity: &world.identity,
                exclusions: &world.exclusions,
                protected: &world.protected,
                runner: &world.helper_runner,
                state_flags: &NoStateFlags,
                security: &NoSecurity,
                peer: PeerCheck::Verified,
                cancel,
            };
            let admin_tasks = AdminTasks(&world.tasks);
            let care = CareStores {
                services: &world.services,
                tasks: &admin_tasks,
                startup: &world.startup,
            };
            let response = handle_request_with_care(request, &deps, Some(&care));

            Ok(encode_response(&response).unwrap())
        }
    } // End of impl Elevation for Loopback.

    /// How a run reaches the helper.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Helper {
        /// No helper exists.
        Absent,
        /// The loopback helper, with the user's consent.
        Allowed,
        /// The loopback helper exists, but the user did not allow admin.
        NotAllowed,
    } // End of enum Helper.

    impl World {
        fn new(name: &str) -> Self {
            let sandbox = Sandbox::new(name).unwrap();
            let folders = FakeKnownFolders::under(sandbox.path());
            let protected = ProtectedPaths::from_known_folders(&folders).unwrap();

            Self {
                sandbox,
                startup: FakeStartupStore::new(),
                services: FakeServiceStore::new().as_admin().with_service(service()),
                tasks: FakeTaskStore::new()
                    .with_task(task(microsoft_task()))
                    .with_task(task(user_task())),
                software: FakeInstalledSoftware::new(),
                runner: FakeRunner::default(),
                helper_runner: FakeRunner::default(),
                free_space: FakeFreeSpace::default(),
                identity: FakeIdentity::default(),
                exclusions: ExclusionList::default(),
                protected,
                helper_log: Mutex::new(Vec::new()),
            }
        } // End of fn new.

        fn history(&self) -> HistoryStore {
            HistoryStore::open(&self.sandbox.path().join("history.db")).unwrap()
        } // End of fn history.

        fn root(&self) -> PathBuf {
            self.sandbox.path().to_path_buf()
        } // End of fn root.

        /// Runs `plan` and returns the summary and the audit lines.
        fn run(
            &self,
            plan: &ConfirmedCarePlan,
            helper: Helper,
            roots: &[PathBuf],
            cancel: &CancelToken,
        ) -> (CareSummary, Vec<AuditRecord>) {
            let mut history = self.history();
            let mut audit = MemoryAuditSink::default();
            let loopback = Loopback(self);
            let clock = || FileTime(NOW);
            let elevation: Option<&dyn Elevation> = match helper {
                Helper::Absent => None,
                Helper::Allowed | Helper::NotAllowed => Some(&loopback),
            };
            let admin = if helper == Helper::Allowed {
                AdminConsent::Allowed
            } else {
                AdminConsent::NotAllowed
            };
            let mut deps = CareDeps {
                startup: &self.startup,
                services: &self.services,
                tasks: &self.tasks,
                software: &self.software,
                runner: &self.runner,
                elevation,
                admin,
                history: &mut history,
                audit: &mut audit,
                free_space: &self.free_space,
                measure_roots: roots,
                clock: &clock,
            };
            let summary = execute(plan, &mut deps, cancel).unwrap();
            let records: Vec<AuditRecord> = audit
                .lines()
                .iter()
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect();

            (summary, records)
        } // End of fn run.

        fn helper_ops(&self) -> Vec<ElevatedOperation> {
            self.helper_log.lock().unwrap().clone()
        } // End of fn helper_ops.
    } // End of impl World.

    // ----- plan building -----

    fn user_slot() -> ApprovedSlot {
        ApprovedSlot {
            scope: StartupScope::User,
            kind: ApprovedKind::Run,
            value_name: WideText::from("CandorTestEntry"),
        }
    } // End of fn user_slot.

    fn config(start_type: ServiceStartType) -> ServiceStartConfig {
        ServiceStartConfig {
            start_type,
            delayed_auto_start: false,
        }
    } // End of fn config.

    fn service() -> ServiceEntry {
        ServiceEntry {
            name: WideText::from("CandorTestService"),
            display_name: WideText::from("Candor test service"),
            binary_path: None,
            start: config(ServiceStartType::Auto),
            state: ServiceRunState::Running,
        }
    } // End of fn service.

    fn microsoft_task() -> TaskPath {
        TaskPath(WideText::from("\\Microsoft\\Windows\\CandorTest\\System"))
    } // End of fn microsoft_task.

    fn user_task() -> TaskPath {
        TaskPath(WideText::from("\\CandorTest\\User"))
    } // End of fn user_task.

    fn task(path: TaskPath) -> ScheduledTaskInfo {
        ScheduledTaskInfo {
            path,
            state: TaskState::Enabled,
            hidden: false,
            author: None,
            actions: Vec::new(),
            triggers: Vec::new(),
        }
    } // End of fn task.

    fn item(id: u32, risk: RiskLevel, elevation: ElevationNeed, action: CareAction) -> CareItem {
        CareItem {
            id: ItemId(id),
            title: format!("item {id}"),
            reason: Message::new("care-outcome-applied"),
            risk,
            preselected: false,
            action,
            elevation,
            reported_bytes: None,
            measured_bytes: None,
        }
    } // End of fn item.

    fn approved_item(id: u32, previous: Option<&[u8]>, new: Option<&[u8]>) -> CareItem {
        let action = CareAction::StartupApproved {
            slot: user_slot(),
            previous: previous.map(<[u8]>::to_vec),
            new: new.map(<[u8]>::to_vec),
        };

        item(id, RiskLevel::Review, ElevationNeed::None, action)
    } // End of fn approved_item.

    fn service_item(id: u32) -> CareItem {
        let action = CareAction::ServiceStart {
            service: WideText::from("CandorTestService"),
            previous: config(ServiceStartType::Auto),
            new: config(ServiceStartType::Disabled),
        };

        item(id, RiskLevel::Advanced, ElevationNeed::Always, action)
    } // End of fn service_item.

    fn task_item(id: u32, path: TaskPath, risk: RiskLevel, elevation: ElevationNeed) -> CareItem {
        let action = CareAction::TaskState {
            task: path,
            previous: TaskState::Enabled,
            new: TaskState::Disabled,
        };

        item(id, risk, elevation, action)
    } // End of fn task_item.

    fn chkdsk_item(id: u32) -> CareItem {
        let action = CareAction::OsMechanism {
            command: chkdsk_scan('D').unwrap(),
        };

        item(id, RiskLevel::Advanced, ElevationNeed::Always, action)
    } // End of fn chkdsk_item.

    fn uninstall_item(id: u32, world: &World) -> CareItem {
        let action = CareAction::Uninstall {
            command: UninstallCommand::Program {
                program: world.root().join("app").join("uninstall.exe"),
                arguments: WideText::from("/S"),
            },
        };

        item(id, RiskLevel::Review, ElevationNeed::None, action)
    } // End of fn uninstall_item.

    fn plan(kind: CarePlanKind, items: Vec<CareItem>, offer: RestorePointOffer) -> CarePlan {
        CarePlan {
            schema_version: CARE_PLAN_SCHEMA_VERSION,
            id: PlanId(format!("care-{kind:?}")),
            kind,
            created_at: FileTime(NOW - 10),
            items,
            restore_point: offer,
            limitations: Vec::new(),
        }
    } // End of fn plan.

    fn confirm(plan: CarePlan, choice: RestorePointChoice) -> ConfirmedCarePlan {
        let hash: PlanHash = care_plan_hash(&plan).unwrap();
        let ids: Vec<ItemId> = plan.items.iter().map(|item| item.id).collect();

        ConfirmedCarePlan::confirm(
            plan,
            &hash,
            &ids,
            ConfirmChannel::Cli,
            FileTime(NOW),
            choice,
        )
        .unwrap()
    } // End of fn confirm.

    fn outcomes(summary: &CareSummary) -> Vec<CareOutcome> {
        summary.items.iter().map(|result| result.outcome).collect()
    } // End of fn outcomes.

    fn is_restore_point(operation: &ElevatedOperation) -> bool {
        matches!(operation, ElevatedOperation::RunOsMechanism { command, .. } if *command == restore_point_command())
    } // End of fn is_restore_point.

    fn reading(root: &Path, free_bytes: u64, taken_at: u64) -> FreeSpace {
        FreeSpace {
            volume_root: root.to_path_buf(),
            free_bytes,
            caller_free_bytes: free_bytes,
            total_bytes: 1_000_000_000,
            taken_at: FileTime(taken_at),
        }
    } // End of fn reading.

    // ----- restore point -----

    #[test]
    fn restore_point_is_offered_at_most_once_per_24_hours() {
        let world = World::new("p3-care-offer");
        let mut history = world.history();
        let advanced = plan(
            CarePlanKind::Startup,
            vec![service_item(1)],
            RestorePointOffer::NotNeeded,
        );
        let review_only = plan(
            CarePlanKind::Startup,
            vec![approved_item(1, Some(&ENABLED), Some(&DISABLED))],
            RestorePointOffer::NotNeeded,
        );
        let last: Option<FileTime> = history.last_restore_point_attempt().unwrap();

        assert_eq!(last, None);
        assert_eq!(
            decide_offer(&advanced, last, FileTime(NOW)),
            RestorePointOffer::Offered
        );
        assert_eq!(
            decide_offer(&review_only, last, FileTime(NOW)),
            RestorePointOffer::NotNeeded
        );

        history
            .insert_restore_point_attempt(
                FileTime(NOW),
                &RestorePointOutcome::Refused { exit_code: 1 },
                None,
            )
            .unwrap();

        let last: Option<FileTime> = history.last_restore_point_attempt().unwrap();
        let an_hour_later = FileTime(NOW + RESTORE_POINT_INTERVAL_TICKS / 24);
        let a_day_later = FileTime(NOW + RESTORE_POINT_INTERVAL_TICKS);

        assert_eq!(last, Some(FileTime(NOW)));
        assert_eq!(
            decide_offer(&advanced, last, an_hour_later),
            RestorePointOffer::SkippedRecent {
                last_attempt: FileTime(NOW)
            }
        );
        assert_eq!(
            decide_offer(&advanced, last, a_day_later),
            RestorePointOffer::Offered
        );
    } // End of fn restore_point_is_offered_at_most_once_per_24_hours.

    #[test]
    fn a_refused_restore_point_is_reported_and_skips_only_advanced_items() {
        let world = World::new("p3-care-restore-refused");

        world
            .startup
            .set_externally(&user_slot(), Some(ENABLED.to_vec()));
        world.runner.script(
            &restore_point_command(),
            CommandOutput {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        );

        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![
                    task_item(
                        1,
                        microsoft_task(),
                        RiskLevel::Advanced,
                        ElevationNeed::None,
                    ),
                    approved_item(2, Some(&ENABLED), Some(&DISABLED)),
                ],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Create,
        );
        let (summary, audit) = world.run(&confirmed, Helper::Absent, &[], &CancelToken::new());

        assert_eq!(
            summary.restore_point,
            RestorePointReport::Refused { exit_code: 1 }
        );
        assert_eq!(
            outcomes(&summary),
            vec![CareOutcome::SkippedNoRestorePoint, CareOutcome::Applied]
        );
        assert!(world.tasks.changes().is_empty());
        assert_eq!(world.runner.ran(), vec![restore_point_command()]);
        assert_eq!(
            world.history().last_restore_point_attempt().unwrap(),
            Some(FileTime(NOW))
        );
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].event.action, AuditAction::OsMechanism);
        assert_eq!(audit[0].event.command, Some(restore_point_command()));

        let next = plan(
            CarePlanKind::Startup,
            vec![service_item(1)],
            RestorePointOffer::NotNeeded,
        );
        let last = world.history().last_restore_point_attempt().unwrap();

        assert!(matches!(
            decide_offer(&next, last, FileTime(NOW + 1)),
            RestorePointOffer::SkippedRecent { .. }
        ));
    } // End of fn a_refused_restore_point_is_reported_and_skips_only_advanced_items.

    #[test]
    fn the_restore_point_runs_before_and_never_after_an_advanced_action() {
        let world = World::new("p3-care-restore-order");

        world
            .startup
            .set_externally(&user_slot(), Some(ENABLED.to_vec()));

        let confirmed = confirm(
            plan(
                CarePlanKind::Maintenance,
                vec![
                    approved_item(1, Some(&ENABLED), Some(&DISABLED)),
                    service_item(2),
                    chkdsk_item(3),
                ],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Create,
        );
        let (summary, audit) = world.run(&confirmed, Helper::Allowed, &[], &CancelToken::new());
        let operations = world.helper_ops();

        assert_eq!(summary.restore_point, RestorePointReport::Created);
        assert_eq!(
            outcomes(&summary),
            vec![
                CareOutcome::Applied,
                CareOutcome::Applied,
                CareOutcome::Completed { exit_code: 0 }
            ]
        );
        assert_eq!(operations.len(), 3);
        assert!(is_restore_point(&operations[0]), "{operations:?}");
        assert!(matches!(
            operations[1],
            ElevatedOperation::SetServiceStart { .. }
        ));
        assert!(!operations.iter().skip(1).any(is_restore_point));
        assert_eq!(
            world.helper_runner.ran(),
            vec![restore_point_command(), chkdsk_scan('D').unwrap()]
        );
        assert!(world.runner.ran().is_empty());
        assert_eq!(audit.len(), 2);
        assert!(
            audit
                .iter()
                .all(|record| record.event.action == AuditAction::OsMechanism)
        );
    } // End of fn the_restore_point_runs_before_and_never_after_an_advanced_action.

    #[test]
    fn skipping_the_restore_point_never_runs_one() {
        let world = World::new("p3-care-restore-skip");
        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![service_item(1)],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Allowed, &[], &CancelToken::new());

        assert_eq!(summary.restore_point, RestorePointReport::NotRequested);
        assert_eq!(outcomes(&summary), vec![CareOutcome::Applied]);
        assert!(!world.helper_ops().iter().any(is_restore_point));
        assert_eq!(world.history().last_restore_point_attempt().unwrap(), None);
    } // End of fn skipping_the_restore_point_never_runs_one.

    // ----- disable, history, undo, drift -----

    #[test]
    fn disable_history_and_undo_restore_the_exact_previous_bytes() {
        let world = World::new("p3-care-undo-flow");

        world
            .startup
            .set_externally(&user_slot(), Some(ENABLED.to_vec()));

        let disable = confirm(
            plan(
                CarePlanKind::Startup,
                vec![approved_item(1, Some(&ENABLED), Some(&DISABLED))],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&disable, Helper::Absent, &[], &CancelToken::new());
        let changes: Vec<ChangeRecord> = world.history().list_changes().unwrap();

        assert_eq!(outcomes(&summary), vec![CareOutcome::Applied]);
        assert_eq!(world.startup.current(&user_slot()), Some(DISABLED.to_vec()));
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].status, ChangeStatus::Applied);
        assert_eq!(summary.items[0].record, Some(changes[0].id));

        let reverse: CareAction = changes[0].action.reverse().unwrap();
        let undo = confirm(
            plan(
                CarePlanKind::Undo,
                vec![item(1, RiskLevel::Review, ElevationNeed::None, reverse)],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (undone, _) = world.run(&undo, Helper::Absent, &[], &CancelToken::new());
        let history = world.history();
        let original = history.get_change(changes[0].id).unwrap().unwrap();
        let undo_record = history
            .get_change(undone.items[0].record.unwrap())
            .unwrap()
            .unwrap();
        let care_runs = history
            .list(&HistoryFilter {
                kind: Some(HistoryKind::CareChange),
                ..HistoryFilter::default()
            })
            .unwrap();
        let undo_runs = history
            .list(&HistoryFilter {
                kind: Some(HistoryKind::CareUndo),
                ..HistoryFilter::default()
            })
            .unwrap();

        assert_eq!(outcomes(&undone), vec![CareOutcome::Applied]);
        assert_eq!(world.startup.current(&user_slot()), Some(ENABLED.to_vec()));
        assert_eq!(original.status, ChangeStatus::Undone);
        assert_eq!(undo_record.undo_of, Some(original.id));
        assert_eq!(undo_record.status, ChangeStatus::Applied);
        assert_eq!(care_runs.len(), 1);
        assert_eq!(undo_runs.len(), 1);
        assert_eq!(undo_runs[0].items_done, 1);
    } // End of fn disable_history_and_undo_restore_the_exact_previous_bytes.

    #[test]
    fn a_drifted_value_is_recorded_and_never_written() {
        let world = World::new("p3-care-drift");
        let other: Vec<u8> = vec![6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        world
            .startup
            .set_externally(&user_slot(), Some(other.clone()));

        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![approved_item(1, Some(&ENABLED), Some(&DISABLED))],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Absent, &[], &CancelToken::new());
        let changes = world.history().list_changes().unwrap();

        assert_eq!(outcomes(&summary), vec![CareOutcome::Drifted]);
        assert!(world.startup.writes().is_empty());
        assert_eq!(world.startup.current(&user_slot()), Some(other));
        assert_eq!(changes[0].status, ChangeStatus::Drifted);
    } // End of fn a_drifted_value_is_recorded_and_never_written.

    // ----- admin routes and guards -----

    #[test]
    fn a_standard_user_service_change_is_refused_without_the_helper() {
        for helper in [Helper::Absent, Helper::NotAllowed] {
            let world = World::new("p3-care-service-no-helper");
            let confirmed = confirm(
                plan(
                    CarePlanKind::Startup,
                    vec![service_item(1)],
                    RestorePointOffer::Offered,
                ),
                RestorePointChoice::Skip,
            );
            let (summary, _) = world.run(&confirmed, helper, &[], &CancelToken::new());

            assert_eq!(outcomes(&summary), vec![CareOutcome::NeedsAdmin]);
            assert_eq!(summary.items[0].record, None);
            assert!(world.services.changes().is_empty());
            assert!(world.helper_ops().is_empty());
            assert!(world.history().list_changes().unwrap().is_empty());
        } // End of for helper.
    } // End of fn a_standard_user_service_change_is_refused_without_the_helper.

    #[test]
    fn a_service_change_goes_only_through_the_helper_and_is_read_back() {
        let world = World::new("p3-care-service-helper");
        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![service_item(1)],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Allowed, &[], &CancelToken::new());

        assert_eq!(outcomes(&summary), vec![CareOutcome::Applied]);
        assert_eq!(
            world.services.changes(),
            vec![(
                WideText::from("CandorTestService"),
                config(ServiceStartType::Disabled)
            )]
        );
        assert!(matches!(
            world.helper_ops().as_slice(),
            [ElevatedOperation::SetServiceStart { .. }]
        ));
    } // End of fn a_service_change_goes_only_through_the_helper_and_is_read_back.

    #[test]
    fn a_denied_task_uses_the_helper_only_with_consent_and_the_item_allowing_it() {
        let cases = [
            (
                Helper::Allowed,
                ElevationNeed::OnAccessDenied,
                CareOutcome::Applied,
            ),
            (
                Helper::NotAllowed,
                ElevationNeed::OnAccessDenied,
                CareOutcome::NeedsAdmin,
            ),
            (
                Helper::Allowed,
                ElevationNeed::None,
                CareOutcome::NeedsAdmin,
            ),
        ];

        for (helper, elevation, expected) in cases {
            let world = World::new("p3-care-task-denied");
            let denied = FakeTaskStore::new()
                .with_task(task(microsoft_task()))
                .denying_changes_to(microsoft_task());
            let world = World {
                tasks: denied,
                ..world
            };
            let confirmed = confirm(
                plan(
                    CarePlanKind::Startup,
                    vec![task_item(
                        1,
                        microsoft_task(),
                        RiskLevel::Advanced,
                        elevation,
                    )],
                    RestorePointOffer::Offered,
                ),
                RestorePointChoice::Skip,
            );
            let (summary, _) = world.run(&confirmed, helper, &[], &CancelToken::new());
            let state = world.tasks.state(&microsoft_task()).unwrap();
            let is_applied = expected == CareOutcome::Applied;

            assert_eq!(outcomes(&summary), vec![expected]);
            assert_eq!(state == TaskState::Disabled, is_applied);
            assert_eq!(!world.helper_ops().is_empty(), is_applied);
        } // End of for case.
    } // End of fn a_denied_task_uses_the_helper_only_with_consent_and_the_item_allowing_it.

    #[test]
    fn a_user_task_changes_directly_without_the_helper() {
        let world = World::new("p3-care-task-direct");
        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![task_item(
                    1,
                    user_task(),
                    RiskLevel::Review,
                    ElevationNeed::None,
                )],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Absent, &[], &CancelToken::new());

        assert_eq!(outcomes(&summary), vec![CareOutcome::Applied]);
        assert_eq!(
            world.tasks.changes(),
            vec![(user_task(), TaskState::Disabled)]
        );
    } // End of fn a_user_task_changes_directly_without_the_helper.

    #[test]
    fn machine_scope_and_unknown_approval_values_are_never_written() {
        let world = World::new("p3-care-guards");
        let machine = CareAction::StartupApproved {
            slot: ApprovedSlot {
                scope: StartupScope::Machine,
                ..user_slot()
            },
            previous: Some(ENABLED.to_vec()),
            new: Some(DISABLED.to_vec()),
        };
        let unknown: Vec<u8> = vec![9, 9, 9];

        world
            .startup
            .set_externally(&user_slot(), Some(unknown.clone()));

        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![
                    item(1, RiskLevel::Advanced, ElevationNeed::None, machine),
                    approved_item(2, Some(&unknown), Some(&DISABLED)),
                ],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Allowed, &[], &CancelToken::new());

        assert_eq!(
            outcomes(&summary),
            vec![
                CareOutcome::Refused {
                    reason: CareRefusal::MachineScope
                },
                CareOutcome::Refused {
                    reason: CareRefusal::UnknownApprovedValue
                },
            ]
        );
        assert!(world.startup.writes().is_empty());
        assert!(world.history().list_changes().unwrap().is_empty());
        assert_eq!(summary.history_id, None);
    } // End of fn machine_scope_and_unknown_approval_values_are_never_written.

    #[test]
    fn a_command_outside_the_catalogue_is_refused_before_the_helper() {
        let world = World::new("p3-care-catalogue");
        let format = CareAction::OsMechanism {
            command: OsCommand {
                program: candor_os::SystemProgram::Chkdsk,
                args: vec!["D:".into(), "/f".into()],
            },
        };
        let confirmed = confirm(
            plan(
                CarePlanKind::Maintenance,
                vec![item(1, RiskLevel::Advanced, ElevationNeed::Always, format)],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, audit) = world.run(&confirmed, Helper::Allowed, &[], &CancelToken::new());

        assert_eq!(
            outcomes(&summary),
            vec![CareOutcome::Refused {
                reason: CareRefusal::NotInCatalogue
            }]
        );
        assert!(world.helper_ops().is_empty());
        assert!(audit.is_empty());
    } // End of fn a_command_outside_the_catalogue_is_refused_before_the_helper.

    #[test]
    fn a_cancelled_run_changes_nothing() {
        let world = World::new("p3-care-cancel");
        let cancel = CancelToken::new();

        world
            .startup
            .set_externally(&user_slot(), Some(ENABLED.to_vec()));
        cancel.cancel();

        let confirmed = confirm(
            plan(
                CarePlanKind::Startup,
                vec![
                    approved_item(1, Some(&ENABLED), Some(&DISABLED)),
                    service_item(2),
                ],
                RestorePointOffer::Offered,
            ),
            RestorePointChoice::Create,
        );
        let (summary, _) = world.run(&confirmed, Helper::Allowed, &[], &cancel);

        assert!(summary.cancelled);
        assert_eq!(
            outcomes(&summary),
            vec![CareOutcome::Cancelled, CareOutcome::Cancelled]
        );
        assert!(world.startup.writes().is_empty());
        assert!(world.helper_ops().is_empty());
    } // End of fn a_cancelled_run_changes_nothing.

    // ----- uninstall -----

    #[test]
    fn an_uninstall_is_measured_before_and_after_and_recorded() {
        let world = World::new("p3-care-uninstall");
        let root = world.root();

        world.free_space.push(reading(&root, 1_000, NOW));
        world.free_space.push(reading(&root, 5_000, NOW + 1));

        let confirmed = confirm(
            plan(
                CarePlanKind::Software,
                vec![uninstall_item(1, &world)],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Absent, &[root], &CancelToken::new());
        let runs = world
            .history()
            .list(&HistoryFilter {
                kind: Some(HistoryKind::Uninstall),
                ..HistoryFilter::default()
            })
            .unwrap();

        assert_eq!(
            outcomes(&summary),
            vec![CareOutcome::Completed { exit_code: 0 }]
        );
        assert_eq!(world.software.runs().len(), 1);
        assert_eq!(summary.measurements.len(), 1);
        assert_eq!(summary.measurements[0].freed_bytes(), Some(4_000));
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].measurements, summary.measurements);
    } // End of fn an_uninstall_is_measured_before_and_after_and_recorded.

    #[test]
    fn an_uninstall_without_a_before_reading_never_runs() {
        let world = World::new("p3-care-uninstall-unmeasured");
        let confirmed = confirm(
            plan(
                CarePlanKind::Software,
                vec![uninstall_item(1, &world)],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Absent, &[], &CancelToken::new());

        assert_eq!(outcomes(&summary), vec![CareOutcome::NotMeasured]);
        assert!(world.software.runs().is_empty());
        assert!(!summary.limitations.is_empty());
    } // End of fn an_uninstall_without_a_before_reading_never_runs.

    #[test]
    fn a_failed_uninstaller_is_recorded_as_failed() {
        let world = World::new("p3-care-uninstall-failed");
        let root = world.root();
        let world = World {
            software: FakeInstalledSoftware::new().with_exit_code(1602),
            ..world
        };

        world.free_space.push(reading(&root, 1_000, NOW));

        let confirmed = confirm(
            plan(
                CarePlanKind::Software,
                vec![uninstall_item(1, &world)],
                RestorePointOffer::NotNeeded,
            ),
            RestorePointChoice::Skip,
        );
        let (summary, _) = world.run(&confirmed, Helper::Absent, &[root], &CancelToken::new());
        let changes = world.history().list_changes().unwrap();

        assert_eq!(
            outcomes(&summary),
            vec![CareOutcome::UninstallerFailed { exit_code: 1602 }]
        );
        assert_eq!(
            changes[0].status,
            ChangeStatus::Failed {
                os_code: Some(1602)
            }
        );
    } // End of fn a_failed_uninstaller_is_recorded_as_failed.

    // ----- history tables and the dry run -----

    #[test]
    fn change_records_round_trip_losslessly() {
        let world = World::new("p3-care-history");
        let mut history = world.history();
        let odd = WideText::from_units(vec![0x0041, 0xDC00, 0x0042]);
        let record = ChangeRecord {
            id: 0,
            plan_hash: PlanHash([5; 32]),
            item: ItemId(u32::MAX),
            title: "Odd entry".to_owned(),
            action: CareAction::StartupApproved {
                slot: ApprovedSlot {
                    value_name: odd,
                    ..user_slot()
                },
                previous: None,
                new: Some(DISABLED.to_vec()),
            },
            status: ChangeStatus::Pending,
            recorded_at: FileTime(NOW),
            updated_at: FileTime(NOW),
            tool_version: "0.0.0-test".to_owned(),
            undo_of: None,
        };
        let id: i64 = history.insert_change(&record).unwrap();
        let failed = ChangeStatus::Failed { os_code: Some(-5) };

        assert_eq!(
            history.get_change(id).unwrap(),
            Some(ChangeRecord {
                id,
                ..record.clone()
            })
        );

        history
            .update_change_status(id, failed, FileTime(NOW + 5))
            .unwrap();

        let listed = history.list_changes().unwrap();

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, failed);
        assert_eq!(listed[0].updated_at, FileTime(NOW + 5));
        assert_eq!(listed[0].action, record.action);
        assert!(
            history
                .update_change_status(id + 1, failed, FileTime(NOW))
                .is_err()
        );
        assert_eq!(history.get_change(id + 1).unwrap(), None);
    } // End of fn change_records_round_trip_losslessly.

    /// A Pending record of `slot` changing ENABLED to DISABLED, as a crash leaves it.
    fn pending_change(history: &mut HistoryStore, value_name: &str, undo_of: Option<i64>) -> i64 {
        let record = ChangeRecord {
            id: 0,
            plan_hash: PlanHash([6; 32]),
            item: ItemId(1),
            title: value_name.to_owned(),
            action: CareAction::StartupApproved {
                slot: ApprovedSlot {
                    value_name: WideText::from(value_name),
                    ..user_slot()
                },
                previous: Some(ENABLED.to_vec()),
                new: Some(DISABLED.to_vec()),
            },
            status: ChangeStatus::Pending,
            recorded_at: FileTime(NOW),
            updated_at: FileTime(NOW),
            tool_version: "0.0.0-test".to_owned(),
            undo_of,
        };

        history.insert_change(&record).unwrap()
    } // End of fn pending_change.

    #[test]
    fn pending_records_are_settled_from_the_value_read_now() {
        let world = World::new("p3-care-reconcile");
        let mut history = world.history();
        let written = pending_change(&mut history, "Written", None);
        let not_written = pending_change(&mut history, "NotWritten", None);
        let other = pending_change(&mut history, "Other", None);
        let slot = |name: &str| ApprovedSlot {
            value_name: WideText::from(name),
            ..user_slot()
        };

        world
            .startup
            .set_externally(&slot("Written"), Some(DISABLED.to_vec()));
        world
            .startup
            .set_externally(&slot("NotWritten"), Some(ENABLED.to_vec()));
        world.startup.set_externally(&slot("Other"), None);

        let readers = ValueReaders {
            startup: &world.startup,
            services: &world.services,
            tasks: &world.tasks,
        };
        let settled = reconcile_pending(&mut history, &readers, FileTime(NOW + 1)).unwrap();
        let status = |id: i64| history.get_change(id).unwrap().unwrap().status;

        assert_eq!(settled, vec![written, not_written, other]);
        assert_eq!(status(written), ChangeStatus::Applied);
        assert_eq!(status(not_written), ChangeStatus::Failed { os_code: None });
        assert_eq!(status(other), ChangeStatus::Drifted);
        assert!(world.startup.writes().is_empty());
    } // End of fn pending_records_are_settled_from_the_value_read_now.

    #[test]
    fn a_settled_undo_marks_its_source_undone_in_the_same_step() {
        let world = World::new("p3-care-reconcile-undo");
        let mut history = world.history();
        let source = pending_change(&mut history, "Source", None);

        history
            .update_change_status(source, ChangeStatus::Applied, FileTime(NOW))
            .unwrap();

        let undo = pending_change(&mut history, "Source", Some(source));
        let slot = ApprovedSlot {
            value_name: WideText::from("Source"),
            ..user_slot()
        };

        world.startup.set_externally(&slot, Some(DISABLED.to_vec()));

        let readers = ValueReaders {
            startup: &world.startup,
            services: &world.services,
            tasks: &world.tasks,
        };

        reconcile_pending(&mut history, &readers, FileTime(NOW + 1)).unwrap();

        assert_eq!(
            history.get_change(undo).unwrap().unwrap().status,
            ChangeStatus::Applied
        );
        assert_eq!(
            history.get_change(source).unwrap().unwrap().status,
            ChangeStatus::Undone
        );
        assert!(
            history
                .finish_change(
                    undo,
                    ChangeStatus::Applied,
                    Some(source + 99),
                    FileTime(NOW)
                )
                .is_err()
        );
        assert_eq!(
            history.get_change(undo).unwrap().unwrap().updated_at,
            FileTime(NOW + 1),
            "a failed finish stores neither update"
        );
    } // End of fn a_settled_undo_marks_its_source_undone_in_the_same_step.

    #[test]
    fn the_dry_run_lists_every_change_and_writes_nothing() {
        let world = World::new("p3-care-dry-run");
        let planned = plan(
            CarePlanKind::Startup,
            vec![
                approved_item(1, Some(&ENABLED), Some(&DISABLED)),
                service_item(2),
            ],
            RestorePointOffer::Offered,
        );
        let lines: Vec<Message> = dry_run(&planned);
        let ids: Vec<&str> = lines.iter().map(Message::id).collect();

        assert_eq!(
            ids,
            vec![
                "care-dry-run-header",
                "care-dry-run-startup",
                "care-dry-run-service",
                "care-dry-run-needs-admin",
                "care-restore-point-offer",
                "care-dry-run-nothing-written",
            ]
        );
        assert!(world.startup.writes().is_empty());
        assert!(world.services.changes().is_empty());
    } // End of fn the_dry_run_lists_every_change_and_writes_nothing.

    #[test]
    fn every_care_message_id_exists_in_care_ftl() {
        let ftl: &str = include_str!("../../../i18n/en-US/care.ftl");
        let defined: Vec<&str> = ftl
            .lines()
            .filter_map(|line| line.split_once(" = ").map(|(id, _)| id))
            .collect();
        let used = [
            "care-outcome-applied",
            "care-outcome-completed",
            "care-outcome-drifted",
            "care-outcome-failed",
            "care-outcome-failed-no-code",
            "care-outcome-not-verified",
            "care-outcome-not-verified-no-code",
            "care-outcome-uninstaller-failed",
            "care-outcome-tool-failed",
            "care-outcome-stopped",
            "care-limitation-stopped",
            "care-limitation-run-record",
            "care-outcome-needs-admin",
            "care-outcome-refused-machine-scope",
            "care-outcome-refused-unknown-value",
            "care-outcome-refused-not-in-catalogue",
            "care-outcome-skipped-no-restore-point",
            "care-outcome-not-measured",
            "care-outcome-cancelled",
            "care-restore-point-not-requested",
            "care-restore-point-created",
            "care-restore-point-refused",
            "care-restore-point-failed",
            "care-summary",
            "care-limitation-free-space",
            "care-limitation-no-before",
            "care-limitation-no-after",
            "care-limitation-no-record",
        ];

        for id in used {
            assert!(defined.contains(&id), "{id} is not in care.ftl");
        } // End of for id.
    } // End of fn every_care_message_id_exists_in_care_ftl.

    // ----- properties (D8, D9) -----

    /// A valid enabled value (flag 0x02 or 0x06, zero tail).
    fn enabled_value() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![Just(2_u8), Just(6_u8)]
            .prop_map(|flag| vec![flag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    } // End of fn enabled_value.

    /// A valid disabled value (flag 0x03, any FILETIME).
    fn disabled_value() -> impl Strategy<Value = Vec<u8>> {
        any::<u64>().prop_map(|ticks| {
            let mut value: Vec<u8> = vec![3, 0, 0, 0];

            value.extend_from_slice(&ticks.to_le_bytes());
            value
        })
    } // End of fn disabled_value.

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        #[test]
        fn undo_of_a_recorded_change_restores_the_exact_previous_bytes(
            previous in proptest::option::of(enabled_value()),
            new in disabled_value(),
        ) {
            let world = World::new("p3-care-prop-undo");

            world.startup.set_externally(&user_slot(), previous.clone());

            let disable = confirm(
                plan(
                    CarePlanKind::Startup,
                    vec![approved_item(1, previous.as_deref(), Some(&new))],
                    RestorePointOffer::NotNeeded,
                ),
                RestorePointChoice::Skip,
            );
            let (applied, _) = world.run(&disable, Helper::Absent, &[], &CancelToken::new());
            let change = world.history().list_changes().unwrap().remove(0);
            let undo = confirm(
                plan(
                    CarePlanKind::Undo,
                    vec![item(1, RiskLevel::Review, ElevationNeed::None, change.action.reverse().unwrap())],
                    RestorePointOffer::NotNeeded,
                ),
                RestorePointChoice::Skip,
            );
            let (undone, _) = world.run(&undo, Helper::Absent, &[], &CancelToken::new());

            prop_assert_eq!(outcomes(&applied), vec![CareOutcome::Applied]);
            prop_assert_eq!(outcomes(&undone), vec![CareOutcome::Applied]);
            prop_assert_eq!(world.startup.current(&user_slot()), previous);
        }

        #[test]
        fn undo_never_overwrites_a_drifted_value(
            previous in enabled_value(),
            new in disabled_value(),
            other in disabled_value(),
        ) {
            prop_assume!(other != new);

            let world = World::new("p3-care-prop-drift");

            world.startup.set_externally(&user_slot(), Some(previous.clone()));

            let disable = confirm(
                plan(
                    CarePlanKind::Startup,
                    vec![approved_item(1, Some(&previous), Some(&new))],
                    RestorePointOffer::NotNeeded,
                ),
                RestorePointChoice::Skip,
            );

            world.run(&disable, Helper::Absent, &[], &CancelToken::new());
            world.startup.set_externally(&user_slot(), Some(other.clone()));

            let change = world.history().list_changes().unwrap().remove(0);
            let undo = confirm(
                plan(
                    CarePlanKind::Undo,
                    vec![item(1, RiskLevel::Review, ElevationNeed::None, change.action.reverse().unwrap())],
                    RestorePointOffer::NotNeeded,
                ),
                RestorePointChoice::Skip,
            );
            let (undone, _) = world.run(&undo, Helper::Absent, &[], &CancelToken::new());
            let original = world.history().get_change(change.id).unwrap().unwrap();

            prop_assert_eq!(outcomes(&undone), vec![CareOutcome::Drifted]);
            prop_assert_eq!(world.startup.current(&user_slot()), Some(other));
            prop_assert_eq!(original.status, ChangeStatus::Applied);
        }
    }
} // End of mod care_executor.
