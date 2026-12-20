//! The private pipe between Candor and the elevated helper, without any elevation: the DACL,
//! first-instance, peer checks on both ends and frame limits. The "other process" is this test
//! binary re-executed as a plain child (no UAC prompt, nothing elevated, no file written).

#![forbid(unsafe_code)]

#[cfg(test)]
mod pipe {
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use candor_os::{CancelToken, OsErrorKind};
    use candor_os_windows::pipe::{PipeClient, PipeConnection, PipeError, PipeServer};
    use candor_os_windows::token::current_user_sid_string;

    /// The variable that tells the re-executed child which pipe to connect to.
    const CHILD_PIPE_VAR: &str = "CANDOR_TEST_PIPE_NAME";

    /// The longest any wait in these tests lasts.
    const TIMEOUT: Duration = Duration::from_secs(60);

    /// The request and response limit used here.
    const LIMIT: usize = 1024;

    /// Not a test: the pipe client the tests start as a separate process. It connects (checking
    /// that the server is its parent), reads one request and echoes it back with a prefix.
    #[test]
    #[ignore = "child process of the pipe tests"]
    fn pipe_client_child() {
        let Some(name) = std::env::var_os(CHILD_PIPE_VAR) else {
            return;
        };
        let name = name.into_string().unwrap();
        let client = PipeClient::connect(&name).unwrap();
        let request = client.receive(LIMIT).unwrap();
        let mut response = b"echo:".to_vec();

        response.extend_from_slice(&request);
        client.send(&response).unwrap();
    } // End of fn pipe_client_child.

    /// Starts this test binary as the pipe client of `name`.
    fn spawn_client(name: &str) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "pipe::pipe_client_child",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD_PIPE_VAR, name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    } // End of fn spawn_client.

    /// Waits for `child` to exit, killing it after [`TIMEOUT`]; true when it succeeded.
    fn finish(mut child: Child) -> bool {
        let started = Instant::now();

        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status.success();
            }
            if started.elapsed() > TIMEOUT {
                child.kill().unwrap();
                child.wait().unwrap();
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
    } // End of fn finish.

    fn cancel_after_timeout() -> CancelToken {
        CancelToken::new().with_deadline(Instant::now() + TIMEOUT)
    } // End of fn cancel_after_timeout.

    #[test]
    fn pipe_dacl_holds_only_the_current_user_sid() {
        let server = PipeServer::create().unwrap();
        let sddl = server.dacl_sddl().unwrap();
        let sid = current_user_sid_string().unwrap();

        assert!(sddl.starts_with("D:P"), "{sddl}");
        assert_eq!(sddl.matches('(').count(), 1, "exactly one ACE: {sddl}");
        assert!(sddl.ends_with(&format!(";;;{sid})")), "{sddl}");
        for broad in [";WD)", ";AN)", ";AU)", ";BU)", ";BA)", ";SY)"] {
            assert!(!sddl.contains(broad), "{broad} in {sddl}");
        }
    } // End of fn pipe_dacl_holds_only_the_current_user_sid.

    #[test]
    fn pipe_second_instance_with_the_same_name_fails() {
        let first = PipeServer::create().unwrap();
        let second = PipeServer::create_named(first.name());

        match second {
            Err(PipeError::Os(error)) => assert_eq!(error.kind(), OsErrorKind::AccessDenied),
            other => panic!("a second instance was created: {other:?}"),
        }
    } // End of fn pipe_second_instance_with_the_same_name_fails.

    #[test]
    fn pipe_expected_child_is_accepted_and_frames_round_trip() {
        let server = PipeServer::create().unwrap();
        let child = spawn_client(server.name());
        let cancel = cancel_after_timeout();
        let connection: PipeConnection = server.accept(child.id(), None, &cancel).unwrap();

        assert_eq!(connection.peer_pid(), child.id());
        connection.send(b"hello", &cancel).unwrap();
        assert_eq!(connection.receive(LIMIT, &cancel).unwrap(), b"echo:hello");
        assert!(finish(child));
    } // End of fn pipe_expected_child_is_accepted_and_frames_round_trip.

    #[test]
    fn pipe_client_that_is_not_the_expected_process_is_refused() {
        let server = PipeServer::create().unwrap();
        let child = spawn_client(server.name());
        let cancel = cancel_after_timeout();
        let expected = std::process::id();
        let refused = server.accept(expected, None, &cancel);

        match refused {
            Err(PipeError::WrongPeer {
                expected: want,
                found,
            }) => {
                assert_eq!(want, expected);
                assert_eq!(found, child.id());
            }
            other => panic!("the wrong client was accepted: {other:?}"),
        }
        assert!(
            !finish(child),
            "the refused child must not complete its exchange"
        );
    } // End of fn pipe_client_that_is_not_the_expected_process_is_refused.

    #[test]
    fn pipe_client_refuses_a_server_that_is_not_the_expected_one() {
        let server = PipeServer::create().unwrap();
        let system_pid: u32 = 4;
        let refused = PipeClient::connect_to(server.name(), system_pid);

        match refused {
            Err(PipeError::WrongPeer { expected, found }) => {
                assert_eq!(expected, system_pid);
                assert_eq!(found, std::process::id());
            }
            other => panic!("the wrong server was accepted: {other:?}"),
        }
    } // End of fn pipe_client_refuses_a_server_that_is_not_the_expected_one.

    #[test]
    fn pipe_client_sees_when_the_server_end_closes() {
        let server = PipeServer::create().unwrap();
        let name = server.name().to_owned();
        let own = std::process::id();
        let accepting = thread::spawn(move || server.accept(own, None, &cancel_after_timeout()));
        let client = PipeClient::connect_to(&name, own).unwrap();
        let connection = accepting.join().unwrap().unwrap();

        let while_open: bool = client.is_server_gone();
        drop(connection);
        let after_close: bool = client.is_server_gone();

        assert!(!while_open);
        assert!(after_close);
    } // End of fn pipe_client_sees_when_the_server_end_closes.

    #[test]
    fn pipe_oversized_frames_are_refused_from_the_header() {
        let server = PipeServer::create().unwrap();
        let name = server.name().to_owned();
        let own = std::process::id();
        let cancel = cancel_after_timeout();
        let accepting = thread::spawn(move || server.accept(own, None, &cancel_after_timeout()));
        let client = PipeClient::connect_to(&name, own).unwrap();
        let connection = accepting.join().unwrap().unwrap();

        connection.send(&[7; 100], &cancel).unwrap();
        assert!(matches!(
            client.receive(10),
            Err(PipeError::Oversized {
                size: 100,
                limit: 10
            })
        ));

        client.send(&[7; 100]).unwrap();
        assert!(matches!(
            connection.receive(10, &cancel),
            Err(PipeError::Oversized {
                size: 100,
                limit: 10
            })
        ));
    } // End of fn pipe_oversized_frames_are_refused_from_the_header.

    #[test]
    fn pipe_accept_stops_when_cancelled() {
        let server = PipeServer::create().unwrap();
        let cancel = CancelToken::new();
        let trigger = cancel.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            trigger.cancel();
        });
        let started = Instant::now();
        let result = server.accept(std::process::id(), None, &cancel);

        canceller.join().unwrap();
        match result {
            Err(PipeError::Os(error)) => assert!(error.is_cancelled()),
            other => panic!("accept did not stop: {other:?}"),
        }
        assert!(started.elapsed() < TIMEOUT);
    } // End of fn pipe_accept_stops_when_cancelled.

    #[test]
    fn pipe_names_outside_the_candor_prefix_are_refused_by_the_client() {
        for name in [
            r"\\.\pipe\other",
            r"D:\CandorTestRoot\file",
            r"\\host\pipe\candor-x",
        ] {
            assert!(matches!(
                PipeClient::connect_to(name, 1),
                Err(PipeError::BadName)
            ));
        }
    } // End of fn pipe_names_outside_the_candor_prefix_are_refused_by_the_client.
} // End of mod pipe.
