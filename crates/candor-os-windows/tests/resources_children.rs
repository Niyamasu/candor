//! The resource probe against helper processes this test starts itself (`candor-test-child`
//! from candor-testkit): known committed memory, known CPU time, known written bytes, a known
//! process tree, a steady grower and a sawtooth. Nothing reads a real user process; the only
//! file written is inside the helper's own Sandbox under `CANDOR_TEST_ROOT`.
//!
//! Lines starting with `MEASURED` are the numbers recorded in the Phase 1 results file
//! (run with `--nocapture` to see them).

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use candor_os::{CancelToken, ProcessAccess, ProcessSample, ResourceProbe};
use candor_os_windows::resources::WindowsResourceProbe;

/// Bytes per mebibyte.
const MIB: u64 = 1024 * 1024;

/// The longest a test waits for one line from a helper.
const LINE_TIMEOUT: Duration = Duration::from_secs(60);

/// Commit tolerance above the requested size. `PrivateUsage` is charged per 4 KiB page; a heap
/// block this large is mapped on its own and rounded up to whole pages plus a small header,
/// and the helper's stdio buffers and the reader thread's stack add well under 1 MiB. 4 MiB
/// leaves room for that and nothing more.
const COMMIT_TOLERANCE: u64 = 4 * MIB;

/// Private working set tolerance below the requested size: every page was written, so every
/// page was resident, but the memory manager may trim working sets under memory pressure (the
/// commit charge is not trimmed). 5 % covers trimming on a busy machine.
const WORKING_SET_TOLERANCE_PERCENT: u64 = 5;

/// Test helpers, in a test-only module so the workspace lints treat them as test code.
#[cfg(test)]
mod support {
    use super::*;

    /// A running helper process with its stdout read on a background thread.
    pub(super) struct Helper {
        pub(super) child: Child,
        pub(super) stdin: Option<ChildStdin>,
        pub(super) lines: Receiver<String>,
    } // End of struct Helper.

    impl Helper {
        /// Starts `candor-test-child` with `args`.
        pub(super) fn spawn(args: &[&str]) -> Self {
            let mut child = Command::new(child_exe())
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start candor-test-child");
            let stdout = child.stdout.take().expect("helper stdout");
            let stdin = child.stdin.take();
            let (sender, lines) = channel::<String>();

            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let is_sent = sender.send(line).is_ok();

                    if !is_sent {
                        break;
                    } // End of if is_sent.
                } // End of for line.
            });

            Self {
                child,
                stdin,
                lines,
            }
        } // End of fn spawn.

        /// The helper's process id.
        pub(super) fn pid(&self) -> u32 {
            self.child.id()
        } // End of fn pid.

        /// Waits for the next line and checks that it starts with `prefix`.
        pub(super) fn expect_line(&self, prefix: &str) -> String {
            let line = self
                .lines
                .recv_timeout(LINE_TIMEOUT)
                .unwrap_or_else(|error| panic!("no {prefix:?} line from the helper: {error}"));

            assert!(
                line.starts_with(prefix),
                "expected {prefix:?}, got {line:?}"
            );
            line
        } // End of fn expect_line.

        /// Sends one line to the helper.
        pub(super) fn send(&mut self, line: &str) {
            let stdin = self.stdin.as_mut().expect("helper stdin");

            writeln!(stdin, "{line}").expect("write to helper");
            stdin.flush().expect("flush helper stdin");
        } // End of fn send.
    } // End of impl Helper.

    impl Drop for Helper {
        fn drop(&mut self) {
            drop(self.stdin.take());
            // Closing stdin releases the helper; its exit status is irrelevant once the test ran,
            // and its watchdog ends it even if this wait were skipped.
            let _ = self.child.wait();
        } // End of fn drop.
    } // End of impl Drop for Helper.

    /// The helper binary, built once per test run (a no-op when it is up to date). `cargo test
    /// -p candor-os-windows` does not build another package's binaries, so the test asks cargo
    /// to build it (the target directory comes from the inherited environment) and takes the
    /// executable path from cargo's JSON messages. `CANDOR_TEST_CHILD` overrides both.
    pub(super) fn child_exe() -> PathBuf {
        static EXE: OnceLock<PathBuf> = OnceLock::new();

        EXE.get_or_init(locate_child).clone()
    } // End of fn child_exe.

    /// Builds the helper with cargo and returns the executable cargo reported.
    fn locate_child() -> PathBuf {
        if let Some(path) = std::env::var_os("CANDOR_TEST_CHILD") {
            return PathBuf::from(path);
        } // End of if let path.

        let cargo = std::env::var_os("CARGO")
            .expect("CARGO is set under cargo test; otherwise set CANDOR_TEST_CHILD");
        let is_release = !cfg!(debug_assertions);
        let mut command = Command::new(cargo);

        command
            .args(["build", "--message-format=json", "-p", "candor-testkit"])
            .args(["--bin", "candor-test-child"])
            .stderr(Stdio::inherit());
        if is_release {
            command.arg("--release");
        } // End of if is_release.

        let output = command.output().expect("run cargo build for the helper");
        let messages = String::from_utf8_lossy(&output.stdout);
        let exe: PathBuf = messages
            .lines()
            .find_map(executable_in)
            .expect("cargo reported no executable for candor-test-child");

        assert!(output.status.success(), "building candor-test-child failed");
        assert!(exe.exists(), "{} does not exist", exe.display());
        exe
    } // End of fn locate_child.

    /// The `executable` path of one cargo JSON message, when it has one. Windows paths cannot
    /// contain quotes, so the only escape to undo is the doubled backslash.
    fn executable_in(message: &str) -> Option<PathBuf> {
        let marker = "\"executable\":\"";
        let start: usize = message.find(marker)? + marker.len();
        let rest: &str = message.get(start..)?;
        let end: usize = rest.find('"')?;
        let escaped: &str = rest.get(..end)?;

        Some(PathBuf::from(escaped.replace("\\\\", "\\")))
    } // End of fn executable_in.

    /// Takes one probe sample of the process `pid`.
    pub(super) fn sample_of(probe: &WindowsResourceProbe, pid: u32) -> ProcessSample {
        probe
            .processes(&CancelToken::new())
            .expect("list processes")
            .into_iter()
            .find(|sample| sample.info.key.pid == pid)
            .unwrap_or_else(|| panic!("process {pid} not listed"))
    } // End of fn sample_of.

    /// Polls the probe until the process `pid` has used at least `wanted` CPU time; panics
    /// after [`LINE_TIMEOUT`].
    pub(super) fn wait_for_cpu(probe: &WindowsResourceProbe, pid: u32, wanted: Duration) {
        let started = Instant::now();

        loop {
            let cpu = sample_of(probe, pid).cpu.expect("cpu times");
            let has_enough = cpu.kernel + cpu.user >= wanted;
            let has_timed_out = started.elapsed() > LINE_TIMEOUT;

            if has_enough {
                break;
            } // End of if has_enough.

            assert!(!has_timed_out, "cpu stayed below {wanted:?}");
            std::thread::sleep(Duration::from_millis(50));
        } // End of loop.
    } // End of fn wait_for_cpu.

    /// Bytes as MiB with two decimals, for the measurement lines.
    pub(super) fn as_mib(bytes: u64) -> f64 {
        bytes as f64 / MIB as f64
    } // End of fn as_mib.
} // End of mod support.

use support::*;

#[test]
fn committed_memory_shows_in_commit_and_private_working_set() {
    let requested_mib: u64 = 64;
    let requested: u64 = requested_mib * MIB;
    let probe = WindowsResourceProbe::new();
    let mut helper = Helper::spawn(&["commit", &requested_mib.to_string()]);

    helper.expect_line("baseline");

    let before = sample_of(&probe, helper.pid())
        .memory
        .expect("memory before");

    helper.send("go");
    helper.expect_line("ready");

    let after = sample_of(&probe, helper.pid())
        .memory
        .expect("memory after");
    let commit_delta: u64 = after.private_commit - before.private_commit;
    let private_before: u64 = before.private_working_set.expect("private working set");
    let private_after: u64 = after.private_working_set.expect("private working set");
    let private_delta: u64 = private_after.saturating_sub(private_before);
    let working_set_floor: u64 = requested - requested * WORKING_SET_TOLERANCE_PERCENT / 100;

    println!(
        "MEASURED commit {requested_mib} MiB: commit delta {:.2} MiB, private working set delta {:.2} MiB, working set delta {:.2} MiB",
        as_mib(commit_delta),
        as_mib(private_delta),
        as_mib(after.working_set.saturating_sub(before.working_set)),
    );
    assert!(
        commit_delta >= requested,
        "commit delta {commit_delta} < {requested}"
    );
    assert!(
        commit_delta <= requested + COMMIT_TOLERANCE,
        "commit delta {commit_delta} too large"
    );
    assert!(
        private_delta >= working_set_floor,
        "private working set delta {private_delta} < {working_set_floor}"
    );
} // End of fn committed_memory_shows_in_commit_and_private_working_set.

#[test]
fn cpu_time_grows_while_the_helper_burns() {
    // CPU time is accumulated per clock tick (15.625 ms by default). The burn is ended by the
    // test once the probe shows it, not by a wall-clock deadline, so a busy machine cannot
    // starve it below the floor. A single spinning thread cannot get more CPU time than the
    // wall time since it started.
    let burn_ms: u64 = 300;
    let burn: Duration = Duration::from_millis(burn_ms);
    let probe = WindowsResourceProbe::new();
    let started = Instant::now();
    let mut helper = Helper::spawn(&["burn"]);

    helper.expect_line("burning");
    // The helper spins until told to stop; it is stopped only once the probe has seen the
    // whole burn, so a busy machine makes the test slower, never wrong.
    wait_for_cpu(&probe, helper.pid(), burn);
    helper.send("stop");
    helper.expect_line("ready");

    let elapsed: Duration = started.elapsed();
    let cpu = sample_of(&probe, helper.pid()).cpu.expect("cpu times");
    let total: Duration = cpu.kernel + cpu.user;

    println!(
        "MEASURED burn {burn_ms} ms: cpu user {} ms, kernel {} ms, wall {} ms",
        cpu.user.as_millis(),
        cpu.kernel.as_millis(),
        elapsed.as_millis(),
    );
    assert!(total >= burn, "cpu {total:?} below the burn");
    assert!(
        total <= elapsed + Duration::from_millis(100),
        "cpu {total:?} above wall {elapsed:?}"
    );
} // End of fn cpu_time_grows_while_the_helper_burns.

#[test]
fn written_bytes_show_in_the_io_counters() {
    let known: u64 = 8 * MIB + 123;
    let probe = WindowsResourceProbe::new();
    let helper = Helper::spawn(&["write", &known.to_string()]);
    let ready = helper.expect_line("ready ");
    let written_path = PathBuf::from(ready.trim_start_matches("ready "));
    let io = sample_of(&probe, helper.pid()).io.expect("io counters");

    println!(
        "MEASURED write {known} bytes: io write bytes {}, write operations {}, other bytes {}",
        io.write_bytes, io.write_operations, io.other_bytes,
    );
    // The sandbox reports its resolved path, so the root is resolved the same way.
    let root = std::fs::canonicalize(std::env::var_os("CANDOR_TEST_ROOT").expect("test root"))
        .expect("resolve test root");

    assert!(
        written_path.starts_with(&root),
        "{} outside {}",
        written_path.display(),
        root.display()
    );
    assert!(
        io.write_bytes >= known,
        "write bytes {} < {known}",
        io.write_bytes
    );
    assert!(io.write_operations >= known / (64 * 1024));
} // End of fn written_bytes_show_in_the_io_counters.

#[test]
fn a_three_level_tree_has_the_right_parent_links() {
    let probe = WindowsResourceProbe::new();
    let helper = Helper::spawn(&["tree", "3"]);
    let mut edges: Vec<(u32, u32)> = vec![(std::process::id(), helper.pid())];

    for _level in 0..2 {
        let line = helper.expect_line("edge ");
        let numbers: Vec<u32> = line
            .split_whitespace()
            .skip(1)
            .map(|part| part.parse().expect("pid"))
            .collect();

        edges.push((numbers[0], numbers[1]));
    } // End of for _level.

    helper.expect_line("ready");

    let samples = probe
        .processes(&CancelToken::new())
        .expect("list processes");

    for (parent, child) in &edges {
        let child_sample = samples
            .iter()
            .find(|s| s.info.key.pid == *child)
            .expect("child listed");
        let parent_sample = samples
            .iter()
            .find(|s| s.info.key.pid == *parent)
            .expect("parent listed");

        assert_eq!(child_sample.info.parent_pid, Some(*parent));
        assert_eq!(child_sample.info.access, ProcessAccess::Limited);
        assert!(parent_sample.info.key.start_time <= child_sample.info.key.start_time);
    } // End of for edge.

    println!(
        "MEASURED tree depth 3: {} parent links verified",
        edges.len()
    );
} // End of fn a_three_level_tree_has_the_right_parent_links.

#[test]
fn a_steady_grower_raises_commit_at_every_step() {
    let (step_mib, interval_ms, steps): (u64, u64, u64) = (8, 150, 8);
    let probe = WindowsResourceProbe::new();
    let mut helper = Helper::spawn(&[
        "grow",
        &step_mib.to_string(),
        &interval_ms.to_string(),
        &steps.to_string(),
    ]);

    helper.expect_line("ready");

    // The helper waits for "go", so the baseline is sampled before any step however busy
    // the machine is.
    let first = sample_of(&probe, helper.pid())
        .memory
        .expect("memory")
        .private_commit;

    helper.send("go");
    helper.expect_line("done");

    let last = sample_of(&probe, helper.pid())
        .memory
        .expect("memory")
        .private_commit;
    let growth: u64 = last - first;
    let expected: u64 = steps * step_mib * MIB;

    println!(
        "MEASURED grow {step_mib} MiB x {steps} every {interval_ms} ms: commit growth {:.2} MiB",
        as_mib(growth),
    );
    assert!(
        growth >= expected - step_mib * MIB,
        "growth {growth} below {expected} minus one step"
    );
    assert!(growth <= expected + COMMIT_TOLERANCE);
} // End of fn a_steady_grower_raises_commit_at_every_step.

#[test]
fn a_sawtooth_goes_up_and_back_down() {
    let (step_mib, interval_ms, steps, cycles): (u64, u64, u64, u64) = (8, 120, 4, 3);
    let probe = WindowsResourceProbe::new();
    let mut helper = Helper::spawn(&[
        "sawtooth",
        &step_mib.to_string(),
        &interval_ms.to_string(),
        &steps.to_string(),
        &cycles.to_string(),
    ]);

    helper.expect_line("ready");

    let first = sample_of(&probe, helper.pid())
        .memory
        .expect("memory")
        .private_commit;
    let mut peak: u64 = first;

    // The baseline is sampled before the helper commits anything.
    helper.send("go");

    // The helper stops at the top of every cycle until told to go on, so each peak is sampled
    // however slowly a loaded machine schedules this test.
    for _cycle in 0..cycles {
        helper.expect_line("peak");

        let commit = sample_of(&probe, helper.pid())
            .memory
            .expect("memory")
            .private_commit;

        peak = peak.max(commit);
        helper.send("go");
    } // End of for _cycle.

    helper.expect_line("done");

    let last = sample_of(&probe, helper.pid())
        .memory
        .expect("memory")
        .private_commit;
    let rise: u64 = peak - first;
    let settled: i128 = i128::from(last) - i128::from(first);

    println!(
        "MEASURED sawtooth {step_mib} MiB x {steps} x {cycles} cycles: peak rise {:.2} MiB, final vs start {:.2} MiB",
        as_mib(rise),
        settled as f64 / MIB as f64,
    );
    assert!(
        rise >= (steps - 1) * step_mib * MIB,
        "peak rise {rise} too small"
    );
    assert!(
        settled.unsigned_abs() <= u128::from(COMMIT_TOLERANCE),
        "commit did not come back: {settled}"
    );
} // End of fn a_sawtooth_goes_up_and_back_down.
