//! The token check and the OS-command runner, without elevation or any system change: the
//! only program run is `powercfg /?` (prints its help text). DISM, Disk Cleanup, vssadmin and
//! every powercfg change run only in the opt-in VM job (`CANDOR_VM_TESTS=1`, ignored here).

#![forbid(unsafe_code)]

mod elevation {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use candor_os::{CancelToken, OsCommand, OsCommandRunner, SystemProgram};
    use candor_os_windows::command_runner::WindowsCommandRunner;
    use candor_os_windows::token::is_elevated;

    /// The opt-in variable of the VM job.
    const VM_TESTS_VAR: &str = "CANDOR_VM_TESTS";

    fn command(program: SystemProgram, args: &[&str]) -> OsCommand {
        OsCommand {
            program,
            args: args.iter().map(OsString::from).collect(),
        }
    } // End of fn command.

    #[test]
    fn token_reports_this_standard_user_session_as_not_elevated() {
        assert!(!is_elevated().unwrap());
    } // End of fn token_reports_this_standard_user_session_as_not_elevated.

    #[test]
    fn command_runner_resolves_programs_under_the_system_root() {
        let runner = WindowsCommandRunner::new().unwrap();
        let root: PathBuf = runner.system_root().to_path_buf();

        assert!(root.is_absolute());
        for program in [
            SystemProgram::Dism,
            SystemProgram::Cleanmgr,
            SystemProgram::Vssadmin,
            SystemProgram::Powercfg,
            SystemProgram::WindowsPowerShell,
        ] {
            let path = runner.program_path(program);

            assert!(
                path.starts_with(root.join("System32")),
                "{}",
                path.display()
            );
            assert!(path.ends_with(program.relative_path()));
        }
    } // End of fn command_runner_resolves_programs_under_the_system_root.

    #[test]
    fn command_runner_passes_arguments_one_by_one() {
        let runner = WindowsCommandRunner::new().unwrap();
        let built = runner.build(&command(
            SystemProgram::WindowsPowerShell,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Delete-DeliveryOptimizationCache -Force",
            ],
        ));
        let args: Vec<&std::ffi::OsStr> = built.get_args().collect();

        assert_eq!(
            PathBuf::from(built.get_program()),
            runner.program_path(SystemProgram::WindowsPowerShell)
        );
        assert_eq!(args.len(), 4);
        assert_eq!(args[3], "Delete-DeliveryOptimizationCache -Force");
    } // End of fn command_runner_passes_arguments_one_by_one.

    #[test]
    fn command_runner_runs_a_read_only_help_text() {
        let runner = WindowsCommandRunner::new().unwrap();
        let output = runner
            .run(
                &command(SystemProgram::Powercfg, &["/?"]),
                &CancelToken::new(),
            )
            .unwrap();

        assert!(!output.stdout.is_empty());
    } // End of fn command_runner_runs_a_read_only_help_text.

    /// The admin need of `powercfg /hibernate off` has no read-only probe: the only proof is
    /// running it as a standard user, which would turn hibernation off if it succeeded. So it
    /// runs only in the opt-in VM job (unelevated there), expecting a refusal.
    #[test]
    #[ignore = "opt-in VM job only (CANDOR_VM_TESTS=1): changes a power setting if it succeeds"]
    fn elevation_powercfg_hibernate_off_needs_administrator_rights() {
        let is_opted_in = std::env::var_os(VM_TESTS_VAR).is_some_and(|value| value == "1");

        if !is_opted_in {
            return;
        }

        assert!(!is_elevated().unwrap(), "run this test unelevated");

        let runner = WindowsCommandRunner::new().unwrap();
        let output = runner
            .run(
                &command(SystemProgram::Powercfg, &["/hibernate", "off"]),
                &CancelToken::new(),
            )
            .unwrap();

        assert_ne!(
            output.exit_code, 0,
            "powercfg /hibernate off ran without admin"
        );
    } // End of fn elevation_powercfg_hibernate_off_needs_administrator_rights.
} // End of mod elevation.
