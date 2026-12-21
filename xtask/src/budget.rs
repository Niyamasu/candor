//! `cargo xtask budget [--entries N] [--files N] [--samples N] [--out DIR]`: measures Candor's
//! own cost against its budgets.
//!
//! Each run is a separate process of the `budget` bench of candor-core, built with the bench
//! (optimized release) profile, so one run's peak memory never leaks into another's:
//!
//! 1. `synthetic`: a scan of a synthetic 2,000,000-entry tree (fake enumerator, no disk);
//! 2. `on-disk`: a scan of a generated tree of 100,000 files in a testkit `Sandbox` under
//!    `CANDOR_TEST_ROOT` (the variable must be set; the tree is removed afterwards);
//! 3. `sampler`: 20 resource samples, timing the CPU each sample costs.
//!
//! The report (`budget-report.md` and `budget-report.json`) goes to `--out`, by default
//! `<target dir>/budget`. The task fails when a run exceeds a budget. The budgets were set
//! from the first measurements on the development machine (2026-12-19, the larger of two runs):
//! memory peaks times 1.5 rounded up to 16 MiB, CPU times 2 rounded up; the raw numbers are in
//! the Phase 1 budget results.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::checks;
use crate::run::{self, XtaskError};

/// One mebibyte.
const MIB: u64 = 1024 * 1024;
/// Entries in the synthetic tree when `--entries` is not given.
const DEFAULT_ENTRIES: u64 = 2_000_000;
/// Files in the on-disk tree when `--files` is not given.
const DEFAULT_FILES: u64 = 100_000;
/// Resource samples when `--samples` is not given.
const DEFAULT_SAMPLES: u64 = 20;
/// The variable naming the root under which test trees may be created.
const TEST_ROOT_VAR: &str = "CANDOR_TEST_ROOT";

/// The limits of one run. A field the run does not report is not checked.
#[derive(Debug, Clone, Copy)]
struct Budget {
    /// The run's name, as the runner prints it.
    run: &'static str,
    /// Highest working set allowed, in bytes.
    peak_working_set: u64,
    /// Highest commit charge allowed, in bytes.
    peak_commit: u64,
    /// CPU time allowed for the measured step, in milliseconds.
    cpu_ms: u64,
    /// CPU time allowed per resource sample (after the first), in microseconds.
    mean_sample_us: Option<u64>,
} // End of struct Budget.

/// The budgets, set from the first measurement (see the module docs). They hold for the
/// default sizes; other `--entries`/`--files` values are reported but not checked.
const BUDGETS: [Budget; 3] = [
    Budget {
        run: "synthetic",
        peak_working_set: 528 * MIB,
        peak_commit: 560 * MIB,
        cpu_ms: 5_000,
        mean_sample_us: None,
    },
    Budget {
        run: "on-disk",
        peak_working_set: 80 * MIB,
        peak_commit: 80 * MIB,
        cpu_ms: 750,
        mean_sample_us: None,
    },
    Budget {
        run: "sampler",
        peak_working_set: 48 * MIB,
        peak_commit: 32 * MIB,
        cpu_ms: 10_000,
        mean_sample_us: Some(350_000),
    },
];

/// The sizes of one budget run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Options {
    entries: u64,
    files: u64,
    samples: u64,
} // End of struct Options.

/// Runs the three measurements, writes the report and checks the budgets.
pub fn run(args: &[String]) -> Result<(), XtaskError> {
    let (options, out_argument): (Options, Option<PathBuf>) = parse_args(args)?;
    require_test_root()?;

    let out_dir: PathBuf = match out_argument {
        Some(folder) => folder,
        None => default_out_dir()?,
    }; // End of match out_argument.

    let runs: [(&str, u64); 3] = [
        ("synthetic", options.entries),
        ("on-disk", options.files),
        ("sampler", options.samples),
    ];
    let mut results: Vec<Value> = Vec::with_capacity(runs.len());

    for (name, count) in runs {
        results.push(measure(name, count)?);
    } // End of for run.

    let is_default_size = options == default_options();
    let violations: Vec<String> = if is_default_size {
        budget_violations(&results)
    } else {
        Vec::new()
    }; // End of if is_default_size.
    write_report(&out_dir, &results, &violations, is_default_size)?;

    finish(violations)
} // End of fn run.

/// The sizes used when no option is given (the ones the budgets hold for).
fn default_options() -> Options {
    Options {
        entries: DEFAULT_ENTRIES,
        files: DEFAULT_FILES,
        samples: DEFAULT_SAMPLES,
    }
} // End of fn default_options.

/// Reads `--entries`, `--files`, `--samples` and `--out` (`None` when `--out` is not given).
fn parse_args(args: &[String]) -> Result<(Options, Option<PathBuf>), XtaskError> {
    let mut options: Options = default_options();
    let mut out_dir: Option<PathBuf> = None;
    for pair in args.chunks(2) {
        let [flag, value] = pair else {
            return Err(usage_error());
        }; // End of let-else pair.

        match flag.as_str() {
            "--entries" => options.entries = positive(flag, value)?,
            "--files" => options.files = positive(flag, value)?,
            "--samples" => options.samples = positive(flag, value)?,
            "--out" => out_dir = Some(PathBuf::from(value)),
            _ => return Err(usage_error()),
        } // End of match flag.
    } // End of for pair.

    Ok((options, out_dir))
} // End of fn parse_args.

/// The usage error.
fn usage_error() -> XtaskError {
    XtaskError::Usage(
        "usage: cargo xtask budget [--entries N] [--files N] [--samples N] [--out DIR]".to_owned(),
    )
} // End of fn usage_error.

/// Parses a positive whole number given for `flag`.
fn positive(flag: &str, value: &str) -> Result<u64, XtaskError> {
    value
        .parse::<u64>()
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| XtaskError::Usage(format!("{flag} needs a positive whole number")))
} // End of fn positive.

/// `<target dir>/budget`, the target folder being `target_directory` of `cargo metadata`
/// (which honours `CARGO_TARGET_DIR` and the `build.target-dir` of `.cargo/config.toml`).
fn default_out_dir() -> Result<PathBuf, XtaskError> {
    let target: PathBuf = checks::target_directory()?;

    Ok(target.join("budget"))
} // End of fn default_out_dir.

/// Fails with a limitation when `CANDOR_TEST_ROOT` is not set (the on-disk run needs it).
fn require_test_root() -> Result<(), XtaskError> {
    let is_set = std::env::var_os(TEST_ROOT_VAR).is_some_and(|value| !value.is_empty());

    if !is_set {
        return Err(XtaskError::Limitation {
            what: "the on-disk budget run".to_owned(),
            why: format!("{TEST_ROOT_VAR} is not set"),
            how: format!(
                "Set {TEST_ROOT_VAR} to an empty folder on a non-system drive and run again."
            ),
        });
    } // End of if not is_set.

    Ok(())
} // End of fn require_test_root.

/// Runs one measurement in its own process and parses its JSON line.
fn measure(name: &str, count: u64) -> Result<Value, XtaskError> {
    let count_text: String = count.to_string();
    let args: [&str; 8] = [
        "bench",
        "--quiet",
        "-p",
        "candor-core",
        "--bench",
        "budget",
        "--",
        name,
    ];
    let mut all_args: Vec<&str> = args.to_vec();
    all_args.push(&count_text);
    println!("budget: running {name} {count}");
    let output: String = run::capture(&run::cargo(), &all_args)?;

    parse_result(name, &output)
} // End of fn measure.

/// The last JSON line of the runner's output.
fn parse_result(name: &str, output: &str) -> Result<Value, XtaskError> {
    let last: Option<&str> = output
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'));
    let parsed: Option<Value> = last.and_then(|line| serde_json::from_str(line).ok());

    parsed.ok_or_else(|| XtaskError::Check {
        check: "budget",
        violations: vec![format!("the {name} run printed no result line")],
    })
} // End of fn parse_result.

/// Every budget exceeded by a result, one line each.
fn budget_violations(results: &[Value]) -> Vec<String> {
    results
        .iter()
        .flat_map(|result| {
            let name: &str = result.get("run").and_then(Value::as_str).unwrap_or("");
            BUDGETS
                .iter()
                .filter(move |budget| budget.run == name)
                .flat_map(move |budget| run_violations(budget, result))
        })
        .collect()
} // End of fn budget_violations.

/// The budgets one run exceeded.
fn run_violations(budget: &Budget, result: &Value) -> Vec<String> {
    let mut limits: Vec<(&str, u64)> = vec![
        ("peak_working_set", budget.peak_working_set),
        ("peak_commit", budget.peak_commit),
        ("cpu_ms", budget.cpu_ms),
    ];

    if let Some(per_sample) = budget.mean_sample_us {
        limits.push(("mean_sample_us", per_sample));
    } // End of if let mean_sample_us.

    limits
        .into_iter()
        .filter_map(|(field, limit)| exceeded(budget.run, result, field, limit))
        .collect()
} // End of fn run_violations.

/// A violation line when `field` is missing or above `limit`.
fn exceeded(run: &str, result: &Value, field: &str, limit: u64) -> Option<String> {
    match result.get(field).and_then(Value::as_u64) {
        Some(value) if value > limit => Some(format!("{run}: {field} {value} > budget {limit}")),
        Some(_) => None,
        None => Some(format!("{run}: {field} missing from the result")),
    } // End of match field.
} // End of fn exceeded.

/// Writes `budget-report.md` and `budget-report.json` into `out_dir`.
fn write_report(
    out_dir: &Path,
    results: &[Value],
    violations: &[String],
    is_checked: bool,
) -> Result<(), XtaskError> {
    std::fs::create_dir_all(out_dir).map_err(|source| io_error(out_dir, source))?;

    let json_path: PathBuf = out_dir.join("budget-report.json");
    let json_text: String = Value::Array(results.to_vec()).to_string();
    std::fs::write(&json_path, json_text).map_err(|source| io_error(&json_path, source))?;

    let markdown_path: PathBuf = out_dir.join("budget-report.md");
    let markdown: String = report_markdown(results, violations, is_checked);
    std::fs::write(&markdown_path, markdown).map_err(|source| io_error(&markdown_path, source))?;

    println!("budget: report written to {}", markdown_path.display());
    Ok(())
} // End of fn write_report.

/// The report as a Markdown table plus the verdict.
fn report_markdown(results: &[Value], violations: &[String], is_checked: bool) -> String {
    let mut text = String::from(
        "# Candor budget report\n\n| run | peak working set (MiB) | peak commit (MiB) | CPU (ms) | \
         wall (ms) | budget WS / commit (MiB) | budget CPU (ms) |\n|---|---|---|---|---|---|---|\n",
    );

    for result in results {
        text.push_str(&report_row(result));
    } // End of for result.

    let verdict: String = if !is_checked {
        "\nNot checked: the budgets hold for the default sizes only.\n".to_owned()
    } else if violations.is_empty() {
        "\nAll runs are within their budgets.\n".to_owned()
    } else {
        format!("\nOver budget:\n\n- {}\n", violations.join("\n- "))
    }; // End of if is_checked.
    text.push_str(&verdict);
    text.push_str("\nRaw results:\n\n```json\n");
    for result in results {
        // Writing to a String cannot fail; the fmt::Result carries no information here.
        let _ = writeln!(text, "{result}");
    } // End of for result.
    text.push_str("```\n");
    text
} // End of fn report_markdown.

/// One table row.
fn report_row(result: &Value) -> String {
    let name: &str = result.get("run").and_then(Value::as_str).unwrap_or("?");
    let budget: Option<&Budget> = BUDGETS.iter().find(|budget| budget.run == name);
    let field = |key: &str| result.get(key).and_then(Value::as_u64).unwrap_or(0);
    let budget_memory: String = budget.map_or_else(String::new, |limits| {
        format!(
            "{} / {}",
            limits.peak_working_set / MIB,
            limits.peak_commit / MIB
        )
    });
    let budget_cpu: String = budget.map_or_else(String::new, |limits| limits.cpu_ms.to_string());

    format!(
        "| {name} | {:.1} | {:.1} | {} | {} | {budget_memory} | {budget_cpu} |\n",
        mebibytes(field("peak_working_set")),
        mebibytes(field("peak_commit")),
        field("cpu_ms"),
        field("wall_ms"),
    )
} // End of fn report_row.

/// Bytes in MiB for display.
#[expect(
    clippy::cast_precision_loss,
    reason = "display only; byte counts stay far below 2^52"
)]
fn mebibytes(bytes: u64) -> f64 {
    bytes as f64 / MIB as f64
} // End of fn mebibytes.

/// An I/O error on `path`.
fn io_error(path: &Path, source: std::io::Error) -> XtaskError {
    XtaskError::Io {
        path: path.to_path_buf(),
        source,
    }
} // End of fn io_error.

/// Ok when nothing exceeded its budget.
fn finish(violations: Vec<String>) -> Result<(), XtaskError> {
    if violations.is_empty() {
        println!("budget: all runs within budget");
        return Ok(());
    } // End of if no violations.

    Err(XtaskError::Check {
        check: "budget",
        violations,
    })
} // End of fn finish.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_over_its_budget_is_reported() {
        let result: Value = serde_json::json!({
            "run": "on-disk", "peak_working_set": 81 * MIB, "peak_commit": 1, "cpu_ms": 1
        });

        let violations: Vec<String> = budget_violations(&[result]);

        assert_eq!(violations.len(), 1);
        assert!(violations[0].contains("peak_working_set"));
    } // End of fn a_result_over_its_budget_is_reported.

    #[test]
    fn a_missing_field_is_a_violation() {
        let result: Value = serde_json::json!({"run": "synthetic", "peak_commit": 1, "cpu_ms": 1});

        assert_eq!(budget_violations(&[result]).len(), 1);
    } // End of fn a_missing_field_is_a_violation.

    #[test]
    fn the_last_json_line_is_parsed() {
        let output = "noise\n{\"run\":\"sampler\",\"cpu_ms\":3}\n";

        let parsed: Value = parse_result("sampler", output).unwrap();

        assert_eq!(parsed.get("cpu_ms").and_then(Value::as_u64), Some(3));
        assert!(parse_result("sampler", "no json").is_err());
    } // End of fn the_last_json_line_is_parsed.

    #[test]
    fn options_parse_and_reject_bad_values() {
        let args: Vec<String> = ["--files", "10", "--out", "x"]
            .iter()
            .map(|text| (*text).to_owned())
            .collect();

        let (options, out) = parse_args(&args).unwrap();

        assert_eq!(options.files, 10);
        assert_eq!(options.entries, DEFAULT_ENTRIES);
        assert_eq!(out, Some(PathBuf::from("x")));
        assert!(parse_args(&["--files".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_args(&["--files".to_owned()]).is_err());
    } // End of fn options_parse_and_reject_bad_values.
} // End of mod tests.
