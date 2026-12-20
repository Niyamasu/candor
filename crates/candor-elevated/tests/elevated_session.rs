//! The helper end to end without any elevation: the helper session runs in this test process
//! (or as a plain child process for the executable tests, started with
//! `__COMPAT_LAYER=RunAsInvoker` because the helper's manifest asks for `requireAdministrator`)
//! against a pipe this test creates.
//! Targets are sandbox files under `CANDOR_TEST_ROOT`; the only registry key touched is
//! `HKCU\Software\CandorTest\<test name>`, deleted afterwards. No UAC prompt, nothing elevated,
//! no OS tool run (the runner is a fake).

#![forbid(unsafe_code)]
#![cfg(windows)]

#[cfg(test)]
mod elevated {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use candor_core::cleaning::{ExclusionList, ProtectedPaths};
    use candor_core::elevation::catalogue::{
        DISK_CLEANUP_HANDLERS, STATE_FLAGS_SELECTED, state_flags_value_name,
    };
    use candor_core::elevation::handler::{restore_state_flags, save_state_flags, select_handlers};
    use candor_core::elevation::{
        ElevatedOperation, ElevatedOutcome, ElevatedRequest, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
        PROTOCOL_VERSION, RefusalReason, decode_response, encode_request,
    };
    use candor_elevated::HelperExit;
    use candor_elevated::session::{
        HelperParts, LoadError, WindowsSecurityWriter, WindowsStateFlags, serve,
    };
    use candor_os::{CancelToken, FileIdentity, FileKey};
    use candor_os_windows::elevation::VolumeCachesKey;
    use candor_os_windows::identity::WindowsFileIdentity;
    use candor_os_windows::pipe::{PipeClient, PipeConnection, PipeServer};
    use candor_os_windows::token::current_user_sid_string;
    use candor_testkit::Sandbox;
    use candor_testkit::fakes::cleaning::{FakeKnownFolders, FakeRunner};
    use candor_testkit::fakes::{FakeServiceStore, FakeStartupStore, FakeTaskStore};

    /// The compatibility-layer variable Windows reads when a process starts.
    const COMPAT_LAYER_VAR: &str = "__COMPAT_LAYER";
    /// Runs the child at the caller's level despite the helper's `requireAdministrator`
    /// manifest: `CreateProcess` would otherwise refuse it with `ERROR_ELEVATION_REQUIRED`
    /// (it never prompts). Only these test children get it; the product starts the helper
    /// through UAC.
    const RUN_AS_INVOKER: &str = "RunAsInvoker";

    /// The longest any wait lasts.
    const TIMEOUT: Duration = Duration::from_secs(60);

    fn cancel() -> CancelToken {
        CancelToken::new().with_deadline(Instant::now() + TIMEOUT)
    } // End of fn cancel.

    /// Parts over a sandbox: real identity and security writer, fake runner, policy from fake
    /// known folders under the sandbox.
    fn parts(sandbox: &Sandbox, exclusions: ExclusionList) -> HelperParts {
        let folders = FakeKnownFolders::under(sandbox.path());

        HelperParts {
            identity: Box::new(WindowsFileIdentity::new()),
            exclusions,
            protected: ProtectedPaths::from_known_folders(&folders).unwrap(),
            runner: Box::new(FakeRunner::default()),
            state_flags: Box::new(NoStateFlags),
            security: Box::new(WindowsSecurityWriter),
            services: Box::new(FakeServiceStore::new().as_admin().with_service(spooler())),
            tasks: Box::new(FakeTaskStore::new().with_task(test_task())),
            startup: Box::new(FakeStartupStore::new().with_boot_events(vec![boot_event()])),
        }
    } // End of fn parts.

    /// A fake service, automatic start.
    fn spooler() -> candor_os::ServiceEntry {
        candor_os::ServiceEntry {
            name: candor_os::WideText::from("CandorTestService"),
            display_name: candor_os::WideText::from("Candor test service"),
            binary_path: None,
            start: auto_start(),
            state: candor_os::ServiceRunState::Stopped,
        }
    } // End of fn spooler.

    fn auto_start() -> candor_os::ServiceStartConfig {
        candor_os::ServiceStartConfig {
            start_type: candor_os::ServiceStartType::Auto,
            delayed_auto_start: false,
        }
    } // End of fn auto_start.

    fn disabled_start() -> candor_os::ServiceStartConfig {
        candor_os::ServiceStartConfig {
            start_type: candor_os::ServiceStartType::Disabled,
            delayed_auto_start: false,
        }
    } // End of fn disabled_start.

    /// A fake task in Candor's test folder, enabled.
    fn test_task() -> candor_os::ScheduledTaskInfo {
        candor_os::ScheduledTaskInfo {
            path: task_path(),
            state: candor_os::TaskState::Enabled,
            hidden: false,
            author: None,
            actions: Vec::new(),
            triggers: Vec::new(),
        }
    } // End of fn test_task.

    fn task_path() -> candor_os::TaskPath {
        candor_os::TaskPath(candor_os::WideText::from("\\CandorTest\\Probe"))
    } // End of fn task_path.

    fn boot_event() -> candor_os::BootEvent {
        candor_os::BootEvent {
            event_id: 100,
            time: candor_os::FileTime(1),
            boot_time_ms: Some(20_000),
            main_path_ms: Some(12_000),
            post_boot_ms: Some(8_000),
            item_name: None,
            item_friendly_name: None,
            degradation_ms: None,
        }
    } // End of fn boot_event.

    /// A store with no handlers (Disk Cleanup is not exercised through the pipe here).
    struct NoStateFlags;

    impl candor_core::elevation::StateFlagsStore for NoStateFlags {
        fn handler_names(&self) -> Result<Vec<String>, candor_os::OsError> {
            Ok(Vec::new())
        }

        fn read(&self, _: &str, _: &str) -> Result<Option<u32>, candor_os::OsError> {
            Ok(None)
        }

        fn write(&self, _: &str, _: &str, _: u32) -> Result<(), candor_os::OsError> {
            Ok(())
        }

        fn remove(&self, _: &str, _: &str) -> Result<(), candor_os::OsError> {
            Ok(())
        }
    }

    /// Sends `request` through a real pipe to an in-process helper session and returns the
    /// decoded outcome and the helper's exit.
    fn exchange<F>(request: &[u8], load: F) -> (ElevatedOutcome, HelperExit)
    where
        F: FnOnce() -> Result<HelperParts, LoadError> + Send,
    {
        let own = std::process::id();
        let server = PipeServer::create().unwrap();
        let client = PipeClient::connect_to(server.name(), own).unwrap();
        let connection: PipeConnection = server.accept(own, None, &cancel()).unwrap();
        let token = cancel();

        thread::scope(|scope| {
            // The helper owns the client end and closes it when done, as the real helper does by
            // exiting; a refused oversized request then cannot block the sender.
            let helper = scope.spawn(move || {
                let exit = serve(&client, load);

                drop(client);
                exit
            });
            let sent = connection.send(request, &token);
            let received = connection.receive(MAX_RESPONSE_BYTES, &token).unwrap();
            let exit = helper.join().unwrap();

            // An oversized request is refused from its header, so the rest of it may never be
            // read; the send result does not matter then.
            drop(sent);
            (decode_response(&received).unwrap().outcome, exit)
        })
    } // End of fn exchange.

    fn request(operation: ElevatedOperation) -> Vec<u8> {
        encode_request(&ElevatedRequest {
            schema_version: PROTOCOL_VERSION,
            operation,
        })
        .unwrap()
    } // End of fn request.

    fn restore(path: &Path, key: FileKey, sddl: &str) -> Vec<u8> {
        request(ElevatedOperation::RestoreSecurity {
            path: path.to_path_buf(),
            file_key: key,
            sddl: sddl.to_owned(),
        })
    } // End of fn restore.

    fn refusal(outcome: &ElevatedOutcome) -> Option<RefusalReason> {
        match outcome {
            ElevatedOutcome::Refused { reason } => Some(*reason),
            _ => None,
        }
    } // End of fn refusal.

    /// A sandbox file under the fake profile's Documents folder.
    fn user_file(sandbox: &Sandbox, name: &str) -> PathBuf {
        let folder = sandbox.path().join("Users").join("me").join("Documents");

        std::fs::create_dir_all(&folder).unwrap();

        let path = folder.join(name);

        std::fs::write(&path, b"sandbox content").unwrap();
        path
    } // End of fn user_file.

    fn other_key(key: FileKey) -> FileKey {
        FileKey {
            volume: key.volume,
            file: candor_os::FileId(key.file.0 ^ 1),
        }
    } // End of fn other_key.

    #[test]
    fn elevated_refuses_a_file_key_mismatch_on_a_real_file() {
        let sandbox = Sandbox::new("elevated-key-mismatch").unwrap();
        let path = user_file(&sandbox, "report.txt");
        let key = WindowsFileIdentity::new().identify(&path).unwrap().key;
        let sddl = format!("D:P(A;;FA;;;{})", current_user_sid_string().unwrap());
        let before = std::fs::read(&path).unwrap();
        let (outcome, exit) = exchange(&restore(&path, other_key(key), &sddl), || {
            Ok(parts(&sandbox, ExclusionList::default()))
        });

        assert_eq!(refusal(&outcome), Some(RefusalReason::FileKeyMismatch));
        assert_eq!(exit, HelperExit::Answered);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    } // End of fn elevated_refuses_a_file_key_mismatch_on_a_real_file.

    #[test]
    fn elevated_restores_a_dacl_only_through_the_matching_handle() {
        let sandbox = Sandbox::new("elevated-restore-dacl").unwrap();
        let path = user_file(&sandbox, "restored.txt");
        let key = WindowsFileIdentity::new().identify(&path).unwrap().key;
        let sddl = format!("D:P(A;;FA;;;{})", current_user_sid_string().unwrap());
        let (outcome, _) = exchange(&restore(&path, key, &sddl), || {
            Ok(parts(&sandbox, ExclusionList::default()))
        });

        assert!(
            matches!(
                outcome,
                ElevatedOutcome::Done {
                    exit_code: None,
                    ..
                }
            ),
            "{outcome:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"sandbox content");
    } // End of fn elevated_restores_a_dacl_only_through_the_matching_handle.

    #[test]
    fn elevated_refuses_protected_and_excluded_targets() {
        let sandbox = Sandbox::new("elevated-protected").unwrap();
        let system_folder = sandbox.path().join("Windows").join("System32");

        std::fs::create_dir_all(&system_folder).unwrap();

        let system_file = system_folder.join("x.dll");

        std::fs::write(&system_file, b"x").unwrap();

        let excluded = user_file(&sandbox, "keep.txt");
        let identity = WindowsFileIdentity::new();
        let system_key = identity.identify(&system_file).unwrap().key;
        let excluded_key = identity.identify(&excluded).unwrap().key;
        let sddl = format!("D:P(A;;FA;;;{})", current_user_sid_string().unwrap());
        let (protected, _) = exchange(&restore(&system_file, system_key, &sddl), || {
            Ok(parts(&sandbox, ExclusionList::default()))
        });
        let exclusions = ExclusionList::from_toml(&format!(
            "schema_version = 1\n[[file]]\nkey = \"{excluded_key}\"\n"
        ))
        .unwrap();
        let (excluded_outcome, _) = exchange(&restore(&excluded, excluded_key, &sddl), || {
            Ok(parts(&sandbox, exclusions.clone()))
        });

        assert_eq!(
            refusal(&protected),
            Some(RefusalReason::Protected),
            "{protected:?}"
        );
        assert_eq!(
            refusal(&excluded_outcome),
            Some(RefusalReason::Excluded),
            "{excluded_outcome:?}"
        );
    } // End of fn elevated_refuses_protected_and_excluded_targets.

    #[test]
    fn elevated_refuses_unknown_operations_without_loading_policy() {
        let unknown: &[u8] = br#"{"schema_version":1,"operation":{"op":"format-disk"}}"#;
        let (outcome, exit) = exchange(unknown, || panic!("policy loaded for a refused request"));

        assert_eq!(refusal(&outcome), Some(RefusalReason::UnknownOperation));
        assert_eq!(exit, HelperExit::Answered);
    } // End of fn elevated_refuses_unknown_operations_without_loading_policy.

    #[test]
    fn elevated_sets_a_service_start_type_only_while_it_is_the_expected_one() {
        let sandbox = Sandbox::new("elevated-service-start").unwrap();
        let applied = request(ElevatedOperation::SetServiceStart {
            plan_hash: candor_core::cleaning::PlanHash([1; 32]),
            item: candor_core::cleaning::ItemId(1),
            service: candor_os::WideText::from("CandorTestService"),
            expected: auto_start(),
            new: disabled_start(),
        });
        let drifted = request(ElevatedOperation::SetServiceStart {
            plan_hash: candor_core::cleaning::PlanHash([1; 32]),
            item: candor_core::cleaning::ItemId(1),
            service: candor_os::WideText::from("CandorTestService"),
            expected: disabled_start(),
            new: auto_start(),
        });
        let (done, _) = exchange(&applied, || Ok(parts(&sandbox, ExclusionList::default())));
        let (refused, _) = exchange(&drifted, || Ok(parts(&sandbox, ExclusionList::default())));

        assert!(matches!(done, ElevatedOutcome::Done { .. }), "{done:?}");
        assert_eq!(refusal(&refused), Some(RefusalReason::Drifted));
    } // End of fn elevated_sets_a_service_start_type_only_while_it_is_the_expected_one.

    #[test]
    fn elevated_refuses_a_task_change_on_drift_and_reads_boot_events() {
        let sandbox = Sandbox::new("elevated-task-boot").unwrap();
        let drifted = request(ElevatedOperation::SetTaskState {
            plan_hash: candor_core::cleaning::PlanHash([2; 32]),
            item: candor_core::cleaning::ItemId(2),
            task: task_path(),
            expected: candor_os::TaskState::Disabled,
            new: candor_os::TaskState::Enabled,
        });
        let boot = request(ElevatedOperation::ReadBootEvents { max_events: 10 });
        let (refused, _) = exchange(&drifted, || Ok(parts(&sandbox, ExclusionList::default())));
        let (events, _) = exchange(&boot, || Ok(parts(&sandbox, ExclusionList::default())));

        assert_eq!(refusal(&refused), Some(RefusalReason::Drifted));

        let ElevatedOutcome::Done { stdout, .. } = events else {
            panic!("boot events not read: {events:?}");
        };

        assert_eq!(
            candor_core::elevation::protocol::decode_boot_events(&stdout).unwrap(),
            vec![boot_event()]
        );
    } // End of fn elevated_refuses_a_task_change_on_drift_and_reads_boot_events.

    #[test]
    fn elevated_refuses_an_oversized_request_from_its_header() {
        let oversized: Vec<u8> = vec![b' '; MAX_REQUEST_BYTES + 1];
        let (outcome, exit) =
            exchange(&oversized, || panic!("policy loaded for a refused request"));

        assert_eq!(refusal(&outcome), Some(RefusalReason::Oversized));
        assert_eq!(exit, HelperExit::Answered);
    } // End of fn elevated_refuses_an_oversized_request_from_its_header.

    #[test]
    fn elevated_executable_without_arguments_prints_usage_and_does_nothing() {
        let output = Command::new(env!("CARGO_BIN_EXE_candor-elevated"))
            .env(COMPAT_LAYER_VAR, RUN_AS_INVOKER)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stderr);

        assert_eq!(
            output.status.code(),
            Some(i32::from(HelperExit::Usage.code()))
        );
        assert!(text.contains("--pipe"), "{text}");
    } // End of fn elevated_executable_without_arguments_prints_usage_and_does_nothing.

    #[test]
    fn elevated_executable_answers_its_parent_over_the_pipe() {
        let server = PipeServer::create().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_candor-elevated"))
            .env(COMPAT_LAYER_VAR, RUN_AS_INVOKER)
            .args([OsString::from("--pipe"), OsString::from(server.name())])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let token = cancel();
        let connection = server.accept(child.id(), None, &token).unwrap();
        let unknown: &[u8] = br#"{"schema_version":1,"operation":{"op":"format-disk"}}"#;

        connection.send(unknown, &token).unwrap();

        let received = connection.receive(MAX_RESPONSE_BYTES, &token).unwrap();
        let status = child.wait().unwrap();

        assert_eq!(
            refusal(&decode_response(&received).unwrap().outcome),
            Some(RefusalReason::UnknownOperation)
        );
        assert_eq!(status.code(), Some(i32::from(HelperExit::Answered.code())));
    } // End of fn elevated_executable_answers_its_parent_over_the_pipe.

    /// A runner whose command runs until it is cancelled (or the test times out), recording
    /// whether the cancel arrived.
    struct BlockingRunner {
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl candor_os::OsCommandRunner for BlockingRunner {
        fn run(
            &self,
            _: &candor_os::OsCommand,
            cancel: &CancelToken,
        ) -> Result<candor_os::CommandOutput, candor_os::OsError> {
            let started = Instant::now();

            while !cancel.is_cancelled() && started.elapsed() < TIMEOUT {
                thread::sleep(Duration::from_millis(20));
            }
            self.cancelled
                .store(cancel.is_cancelled(), std::sync::atomic::Ordering::SeqCst);
            Err(candor_os::OsError::cancelled(
                candor_os::OsOperation::RunCommand,
                candor_os::OsTarget::System,
            ))
        }
    }

    #[test]
    fn elevated_cancels_a_running_command_when_candor_closes_the_pipe() {
        let Ok(sandbox) = Sandbox::new("elevated-watcher") else {
            eprintln!("skipped: CANDOR_TEST_ROOT is not set");
            return;
        };
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = cancelled.clone();
        let own = std::process::id();
        let server = PipeServer::create().unwrap();
        let client = PipeClient::connect_to(server.name(), own).unwrap();
        let connection: PipeConnection = server.accept(own, None, &cancel()).unwrap();
        let command = candor_os::OsCommand {
            program: candor_os::SystemProgram::Powercfg,
            args: vec![OsString::from("/a")],
        };
        let mechanism = request(ElevatedOperation::RunOsMechanism {
            plan_hash: candor_core::cleaning::PlanHash([0; 32]),
            item: candor_core::cleaning::ItemId(1),
            command,
        });
        let started = Instant::now();

        let exit: HelperExit = thread::scope(|scope| {
            let helper = scope.spawn(|| {
                serve(&client, || {
                    let mut built = parts(&sandbox, ExclusionList::default());
                    built.runner = Box::new(BlockingRunner { cancelled: seen });
                    Ok(built)
                })
            });

            connection.send(&mechanism, &cancel()).unwrap();
            thread::sleep(Duration::from_millis(300));
            drop(connection);
            helper.join().unwrap()
        });

        assert!(cancelled.load(std::sync::atomic::Ordering::SeqCst));
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(exit, HelperExit::Failed);
    } // End of fn elevated_cancels_a_running_command_when_candor_closes_the_pipe.

    /// Deletes the test registry key when dropped, so a failed assertion still cleans up.
    struct TestKeyGuard(&'static str);

    impl Drop for TestKeyGuard {
        fn drop(&mut self) {
            VolumeCachesKey::delete_test_key(self.0).unwrap();
        }
    }

    #[test]
    fn elevated_state_flags_save_select_restore_round_trip_on_the_test_key() {
        const KEY_NAME: &str = "elevated-state-flags";
        let handlers: Vec<&str> = DISK_CLEANUP_HANDLERS
            .iter()
            .map(|(_, handler)| *handler)
            .chain(["Temporary Files"])
            .collect();
        let key = VolumeCachesKey::create_test_key(KEY_NAME, &handlers).unwrap();
        let _guard = TestKeyGuard(KEY_NAME);
        let value = state_flags_value_name();

        key.write_dword("Temporary Files", &value, 2).unwrap();
        key.write_dword("Thumbnail Cache", &value, 7).unwrap();

        let store = WindowsStateFlags::new(key);
        let saved = save_state_flags(&store, &value).unwrap();
        let confirmed = vec!["Update Cleanup".to_owned()];

        select_handlers(&store, &saved, &confirmed, &value).unwrap();
        assert_eq!(
            candor_core::elevation::StateFlagsStore::read(&store, "Update Cleanup", &value)
                .unwrap(),
            Some(STATE_FLAGS_SELECTED)
        );
        assert_eq!(
            candor_core::elevation::StateFlagsStore::read(&store, "Temporary Files", &value)
                .unwrap(),
            None
        );

        restore_state_flags(&store, &saved, &value).unwrap();

        let restored = save_state_flags(&store, &value).unwrap();

        assert_eq!(restored, saved);
        assert!(restored.contains(&("Temporary Files".to_owned(), Some(2))));
        assert!(restored.contains(&("Thumbnail Cache".to_owned(), Some(7))));
        assert!(restored.contains(&("Update Cleanup".to_owned(), None)));
    } // End of fn elevated_state_flags_save_select_restore_round_trip_on_the_test_key.

    #[test]
    fn elevated_test_key_names_are_confined_to_candor_test() {
        for bad in ["", r"..\Run", r"x\y", "a b"] {
            assert!(VolumeCachesKey::create_test_key(bad, &[]).is_err(), "{bad}");
        }
    } // End of fn elevated_test_key_names_are_confined_to_candor_test.
} // End of mod elevated.
