//! The budget runner: one measured run of Candor's own cost, printed as one JSON line.
//!
//! `cargo xtask budget` starts it through `cargo bench -p candor-core --bench budget -- <run>`
//! (the bench profile is the optimized release profile). Runs:
//!
//! - `synthetic <entries>`: scans a synthetic tree of `entries` entries (no disk);
//! - `on-disk <files>`: creates a tree of `files` files in a testkit `Sandbox` under
//!   `CANDOR_TEST_ROOT`, then scans it with the Windows walker (removed afterwards);
//! - `sampler <samples>`: takes `samples` resource samples with the Windows probe and reports
//!   the CPU time each sample cost (the `--self-cost` overhead data);
//! - `private-ws`: lists every process with the private working set Candor reads, for the
//!   Task Manager comparison.
//!
//! Peak working set and peak commit come from `GetProcessMemoryInfo` and cover the whole
//! process lifetime; CPU time is the process's kernel + user time spent in the measured step.

#![forbid(unsafe_code)]

#[cfg(windows)]
#[path = "support/synthetic.rs"]
mod synthetic;

#[cfg(windows)]
mod runs {
    //! The measured runs (Windows only: they read the process's own counters).

    use std::error::Error;
    use std::fmt::Write as _;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use candor_core::CoreError;
    use candor_core::resources::sampler::{Sampler, SamplerConfig};
    use candor_core::storage::RunControl;
    use candor_core::storage::scan::{ScanOptions, ScanOutcome, scan};
    use candor_os::{CancelToken, NullProgress, ProcessSample, VolumeSource};
    use candor_os_windows::processes::list_processes;
    use candor_os_windows::resources::WindowsResourceProbe;
    use candor_os_windows::self_cost::{self, SelfCost};
    use candor_os_windows::walker::WindowsVolumeSource;
    use candor_testkit::Sandbox;

    use crate::synthetic::{Shape, SyntheticVolume};

    /// The boxed error every run returns (a bench binary, not a library).
    pub type RunError = Box<dyn Error>;

    /// The root of the synthetic tree.
    const SYNTHETIC_ROOT: &str = r"S:\synthetic";
    /// Files per folder in the on-disk tree.
    const FILES_PER_FOLDER: u64 = 1_000;
    /// The largest on-disk file, in bytes (sizes cycle below it).
    const MAX_DISK_FILE: u64 = 4_096;
    /// The pause between two resource samples.
    const SAMPLE_PAUSE: Duration = Duration::from_millis(250);

    /// Runs the named measurement and returns its JSON line.
    ///
    /// # Errors
    ///
    /// A usage error for an unknown run or a bad count, or the run's own failure.
    pub fn dispatch(args: &[String]) -> Result<String, RunError> {
        let run: &str = args.first().map_or("", String::as_str);
        let count: Option<u64> = args.get(1).and_then(|text| text.parse().ok());

        match (run, count) {
            ("synthetic", Some(entries)) => synthetic_run(entries),
            ("on-disk", Some(files)) => on_disk_run(files),
            ("sampler", Some(samples)) => sampler_run(samples),
            ("private-ws", _) => private_working_sets(),
            _ => Err(usage().into()),
        } // End of match run.
    } // End of fn dispatch.

    /// The usage text.
    fn usage() -> String {
        "usage: budget <synthetic N | on-disk N | sampler N | private-ws>".to_owned()
    } // End of fn usage.

    /// Scans a synthetic tree of `entries` entries.
    fn synthetic_run(entries: u64) -> Result<String, RunError> {
        let volume = SyntheticVolume::new(SYNTHETIC_ROOT, Shape::for_entries(entries));
        let roots: Vec<PathBuf> = vec![volume.root().to_path_buf()];
        let planned: u64 = volume.shape().entries();
        eprintln!("budget: synthetic tree of {planned} entries");

        measured_scan("synthetic", &volume, &roots)
    } // End of fn synthetic_run.

    /// Creates `files` files in a sandbox, then scans them with the Windows walker.
    fn on_disk_run(files: u64) -> Result<String, RunError> {
        let sandbox = Sandbox::new("budget-tree")?;
        let created: Instant = Instant::now();
        build_disk_tree(&sandbox, files)?;
        let build_seconds: f64 = created.elapsed().as_secs_f64();
        eprintln!("budget: created {files} files in {build_seconds:.1} s");
        let volume = WindowsVolumeSource::new();
        let roots: Vec<PathBuf> = vec![sandbox.path().to_path_buf()];

        measured_scan("on-disk", &volume, &roots)
    } // End of fn on_disk_run.

    /// Writes `files` small files, [`FILES_PER_FOLDER`] per folder.
    fn build_disk_tree(sandbox: &Sandbox, files: u64) -> Result<(), RunError> {
        let tree = sandbox.tree();

        for number in 0..files {
            let folder: u64 = number / FILES_PER_FOLDER;
            let size: u64 = (number * 37) % MAX_DISK_FILE;
            let relative: String = format!(r"d{folder:04}\f{number}.dat");
            tree.file(relative, size)?;
        } // End of for number.

        Ok(())
    } // End of fn build_disk_tree.

    /// Scans `roots` through `source` and measures the scan.
    fn measured_scan<S: VolumeSource>(
        run: &str,
        source: &S,
        roots: &[PathBuf],
    ) -> Result<String, RunError> {
        let before: SelfCost = self_cost::measure()?;
        let started: Instant = Instant::now();
        let outcome: ScanOutcome = scan_roots(source, roots)?;
        let wall: Duration = started.elapsed();
        let after: SelfCost = self_cost::measure()?;
        let tree_bytes: usize = tree_heap_bytes(&outcome);
        let mut line: String = cost_line(run, &before, &after, wall);
        write!(
            line,
            r#","entries":{},"files":{},"issues":{},"tree_bytes":{}}}"#,
            outcome.counters.entries,
            outcome.counters.files,
            outcome.issues.len(),
            tree_bytes,
        )?;

        Ok(line)
    } // End of fn measured_scan.

    /// Scans with the default options and no progress.
    fn scan_roots<S: VolumeSource>(
        source: &S,
        roots: &[PathBuf],
    ) -> Result<ScanOutcome, CoreError> {
        let cancel = CancelToken::new();
        let control = RunControl::new(&cancel, &NullProgress);

        scan(source, roots, &ScanOptions::default(), control)
    } // End of fn scan_roots.

    /// The heap bytes the scan tree reports for itself.
    fn tree_heap_bytes(outcome: &ScanOutcome) -> usize {
        let memory = outcome.tree.memory();

        memory.node_bytes + memory.name_bytes + memory.side_table_bytes
    } // End of fn tree_heap_bytes.

    /// The common JSON fields, without the closing brace.
    fn cost_line(run: &str, before: &SelfCost, after: &SelfCost, wall: Duration) -> String {
        let cpu: Duration = after.cpu_since(before);

        format!(
            r#"{{"run":"{run}","wall_ms":{},"cpu_ms":{},"peak_working_set":{},"peak_commit":{},"working_set_before":{},"commit_before":{}"#,
            wall.as_millis(),
            cpu.as_millis(),
            after.peak_working_set,
            after.peak_commit,
            before.working_set,
            before.commit,
        )
    } // End of fn cost_line.

    /// Takes `samples` resource samples and reports the CPU each one cost.
    fn sampler_run(samples: u64) -> Result<String, RunError> {
        let probe = WindowsResourceProbe::new();
        let mut sampler = Sampler::new(SamplerConfig::default());
        let cancel = CancelToken::new();
        let started: Instant = Instant::now();
        let before: SelfCost = self_cost::measure()?;
        let mut per_sample: Vec<Duration> = Vec::new();

        for _ in 0..samples {
            let cost: Duration = one_sample_cost(&probe, &mut sampler, &cancel, started)?;
            per_sample.push(cost);
            std::thread::sleep(SAMPLE_PAUSE);
        } // End of for sample.

        let after: SelfCost = self_cost::measure()?;
        let wall: Duration = started.elapsed();
        let mut line: String = cost_line("sampler", &before, &after, wall);
        let stats: SampleStats = SampleStats::of(&per_sample);
        write!(
            line,
            r#","samples":{},"tracked":{},"first_sample_us":{},"mean_sample_us":{},"max_sample_us":{},"memory_bound_bytes":{}}}"#,
            per_sample.len(),
            sampler.tracked_processes(),
            stats.first.as_micros(),
            stats.mean_after_first.as_micros(),
            stats.max.as_micros(),
            sampler.config().memory_bound_bytes(),
        )?;

        Ok(line)
    } // End of fn sampler_run.

    /// Takes one sample and returns the process CPU time it cost.
    fn one_sample_cost(
        probe: &WindowsResourceProbe,
        sampler: &mut Sampler,
        cancel: &CancelToken,
        started: Instant,
    ) -> Result<Duration, RunError> {
        let before: SelfCost = self_cost::measure()?;
        let samples: Vec<ProcessSample> = sampler.sample_once(probe, cancel, started.elapsed())?;
        let after: SelfCost = self_cost::measure()?;
        std::hint::black_box(samples);

        Ok(after.cpu_since(&before))
    } // End of fn one_sample_cost.

    /// First, mean (excluding the first, which opens the PDH queries) and largest sample cost.
    struct SampleStats {
        first: Duration,
        mean_after_first: Duration,
        max: Duration,
    } // End of struct SampleStats.

    impl SampleStats {
        /// Summarizes the per-sample costs.
        fn of(costs: &[Duration]) -> Self {
            let first: Duration = costs.first().copied().unwrap_or_default();
            let rest: &[Duration] = costs.get(1..).unwrap_or_default();
            let total: Duration = rest.iter().sum();
            let count: u32 = u32::try_from(rest.len()).unwrap_or(u32::MAX).max(1);
            let max: Duration = costs.iter().max().copied().unwrap_or_default();

            Self {
                first,
                mean_after_first: total / count,
                max,
            }
        } // End of fn of.
    } // End of impl SampleStats.

    /// Lists every process with Candor's private working set (`pid:bytes`, `-` when unknown).
    fn private_working_sets() -> Result<String, RunError> {
        let cancel = CancelToken::new();
        let samples: Vec<ProcessSample> = list_processes(&cancel)?;
        let mut line = String::from(r#"{"run":"private-ws","processes":{"#);

        for (position, sample) in samples.iter().enumerate() {
            let separator: &str = if position == 0 { "" } else { "," };
            let bytes: Option<u64> = sample
                .memory
                .as_ref()
                .and_then(|memory| memory.private_working_set);
            let value: String = bytes.map_or_else(|| "null".to_owned(), |b| b.to_string());
            write!(line, r#"{separator}"{}":{value}"#, sample.info.key.pid)?;
        } // End of for sample.

        line.push_str("}}");
        Ok(line)
    } // End of fn private_working_sets.
} // End of mod runs.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    // `cargo bench` appends `--bench`; it is not a run argument.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|argument| argument != "--bench")
        .collect();

    match runs::dispatch(&args) {
        Ok(line) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("budget: {error}");
            std::process::ExitCode::FAILURE
        }
    } // End of match dispatch.
} // End of fn main.

#[cfg(not(windows))]
fn main() {
    eprintln!("budget: the budget runs read Windows process counters; nothing to do here");
} // End of fn main.
