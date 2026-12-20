//! The Restart Manager probe on sandbox files under `CANDOR_TEST_ROOT`: a file this test holds
//! open is reported with this process's id, a closed file is not. Query only: no process is
//! closed or restarted.

#![forbid(unsafe_code)]

mod in_use {
    use std::fs::File;
    use std::io::Write;

    use candor_os::{CancelToken, InUseProbe, ProcessUse};
    use candor_os_windows::in_use::WindowsInUse;
    use candor_testkit::Sandbox;

    fn own_entries(users: &[ProcessUse]) -> Vec<&ProcessUse> {
        let own = std::process::id();

        users.iter().filter(|user| user.pid == own).collect()
    } // End of fn own_entries.

    #[test]
    fn in_use_reports_a_file_held_open_by_this_process() {
        let sandbox = Sandbox::new("in-use-held").unwrap();
        let path = sandbox.path().join("held.txt");
        let mut held = File::create(&path).unwrap();

        held.write_all(b"held open").unwrap();

        let users = WindowsInUse::new()
            .users_of(&path, &CancelToken::new())
            .unwrap();
        let own = own_entries(&users);

        assert_eq!(own.len(), 1, "{users:?}");
        assert!(own[0].start_time.0 > 0);
        drop(held);
    } // End of fn in_use_reports_a_file_held_open_by_this_process.

    #[test]
    fn in_use_does_not_report_a_closed_file() {
        let sandbox = Sandbox::new("in-use-closed").unwrap();
        let path = sandbox.path().join("closed.txt");

        std::fs::write(&path, b"closed").unwrap();

        let users = WindowsInUse::new()
            .users_of(&path, &CancelToken::new())
            .unwrap();

        assert!(own_entries(&users).is_empty(), "{users:?}");
    } // End of fn in_use_does_not_report_a_closed_file.

    #[test]
    fn in_use_stops_when_cancelled() {
        let sandbox = Sandbox::new("in-use-cancelled").unwrap();
        let path = sandbox.path().join("any.txt");
        let cancel = CancelToken::new();

        std::fs::write(&path, b"x").unwrap();
        cancel.cancel();

        let result = WindowsInUse::new().users_of(&path, &cancel);

        assert!(result.unwrap_err().is_cancelled());
    } // End of fn in_use_stops_when_cancelled.
} // End of mod in_use.
