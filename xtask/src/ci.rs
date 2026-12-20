//! `cargo xtask ci`: every quality gate, cheapest first, stopping at the first failure.
//! `cargo xtask recovery-metrics [--out DIR]`: the recovery harness over the synthetic images
//! (and the Windows-made ones when `CANDOR_RECOVERY_IMAGES` is set), writing
//! `recovery-metrics.json` into DIR (default: the cargo target folder).

use std::path::PathBuf;

use crate::run::{self, Step, XtaskError};
use crate::{checks, policy};

/// Runs the gates in order and prints what was skipped and why.
pub fn run(args: &[String]) -> Result<(), XtaskError> {
    let has_arguments = !args.is_empty();

    if has_arguments {
        return Err(XtaskError::Usage("ci takes no arguments".to_owned()));
    } // End of if has_arguments.

    let mut skipped: Vec<String> = Vec::new();

    check_test_root(&mut skipped)?;
    run::run_step(&Step::cargo("format", &["fmt", "--all", "--check"]))?;
    run_structural_checks()?;
    run::run_step(&clippy_step())?;
    run_tests()?;
    run::run_step(&docs_step())?;
    run_dependency_policy(&mut skipped)?;
    run_frontend_gate(&mut skipped)?;
    print_summary(&skipped);
    Ok(())
} // End of fn run.

/// The dependency-direction and forbid-unsafe checks over `cargo metadata`, the dependency
/// table rows and the rule-file schema.
fn run_structural_checks() -> Result<(), XtaskError> {
    println!("==> structural checks");

    let metadata: serde_json::Value = checks::load_metadata()?;

    checks::check_dependency_direction(&metadata)?;
    checks::check_forbid_unsafe(&metadata)?;
    checks::check_raw_read_access()?;
    let gui_reached: std::collections::BTreeSet<String> = checks::load_shipped_tree("candor-gui")?;
    let core_reached: std::collections::BTreeSet<String> =
        checks::load_shipped_tree("candor-core")?;

    checks::check_offline_gui(&gui_reached, &core_reached)?;
    policy::check_dependency_rows()?;
    policy::check_rule_schema()
} // End of fn run_structural_checks.

/// Clippy over every target and feature, warnings as errors.
fn clippy_step() -> Step {
    Step::cargo(
        "lints",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ],
    )
} // End of fn clippy_step.

/// Tests with cargo-nextest when installed (plus doctests, which nextest does not run),
/// otherwise with cargo test.
fn run_tests() -> Result<(), XtaskError> {
    let cargo: String = run::cargo();
    let has_nextest = run::is_available(&cargo, &["nextest", "--version"]);

    if has_nextest {
        run::run_step(&Step::cargo(
            "tests (nextest)",
            &["nextest", "run", "--workspace", "--all-features"],
        ))?;
        run::run_step(&Step::cargo(
            "doctests",
            &["test", "--doc", "--workspace", "--all-features"],
        ))
    } else {
        println!("cargo-nextest is not installed: running cargo test instead");
        run::run_step(&Step::cargo(
            "tests",
            &["test", "--workspace", "--all-features"],
        ))
    } // End of if has_nextest.
} // End of fn run_tests.

/// Documentation with rustdoc warnings as errors.
fn docs_step() -> Step {
    Step::cargo(
        "docs",
        &["doc", "--workspace", "--no-deps", "--all-features"],
    )
    .env("RUSTDOCFLAGS", "-D warnings")
} // End of fn docs_step.

/// cargo-deny (advisories, licenses, bans, sources) when installed; skipped and said otherwise.
fn run_dependency_policy(skipped: &mut Vec<String>) -> Result<(), XtaskError> {
    let cargo: String = run::cargo();
    let has_deny = run::is_available(&cargo, &["deny", "--version"]);

    if has_deny {
        run::run_step(&Step::cargo("dependency policy", &["deny", "check"]))
    } else if is_ci_build() {
        Err(XtaskError::Usage(
            "cargo-deny is required on a CI build (cargo install cargo-deny --locked)".to_owned(),
        ))
    } else {
        skipped.push(
            "dependency policy: cargo-deny is not installed (cargo install cargo-deny --locked)"
                .to_owned(),
        );
        Ok(())
    } // End of if has_deny.
} // End of fn run_dependency_policy.

/// The GUI frontend, relative to the workspace root.
const FRONTEND_DIR: &str = "crates/candor-gui/frontend";

/// The npm scripts of the frontend gate, in order: a clean install from the lock file, the
/// type check, the unit and component tests, the build, the no-external-URL check of the
/// built files, and the advisory check (high severity fails).
const FRONTEND_STEPS: [(&str, &[&str]); 6] = [
    ("frontend install", &["ci"]),
    ("frontend type check", &["run", "typecheck"]),
    ("frontend tests", &["test"]),
    ("frontend build", &["run", "build"]),
    ("frontend dist check", &["run", "check:dist"]),
    ("frontend advisories", &["audit", "--audit-level=high"]),
];

/// The npm program (`npm.cmd` on Windows, where `npm` is a batch file).
fn npm() -> &'static str {
    if cfg!(windows) { "npm.cmd" } else { "npm" }
} // End of fn npm.

/// The frontend gate (Phase 5): every step of [`FRONTEND_STEPS`] in the frontend folder.
/// Without npm a CI build fails and a local run lists the gate as skipped.
fn run_frontend_gate(skipped: &mut Vec<String>) -> Result<(), XtaskError> {
    let has_npm = run::is_available(npm(), &["--version"]);

    if has_npm {
        FRONTEND_STEPS
            .iter()
            .try_for_each(|(name, args)| run::run_step(&npm_step(name, args)))
    } else if is_ci_build() {
        Err(XtaskError::Usage(
            "npm (Node.js) is required on a CI build for the frontend gate".to_owned(),
        ))
    } else {
        skipped.push("frontend gate: npm (Node.js) is not installed".to_owned());
        Ok(())
    } // End of if has_npm.
} // End of fn run_frontend_gate.

/// An npm step run in the frontend folder (`--prefix`, since steps run from the root).
fn npm_step(name: &str, args: &[&str]) -> Step {
    let mut all: Vec<String> = vec!["--prefix".to_owned(), FRONTEND_DIR.to_owned()];

    all.extend(args.iter().map(|arg| (*arg).to_owned()));
    Step {
        name: name.to_owned(),
        program: npm().to_owned(),
        args: all,
        envs: Vec::new(),
    }
} // End of fn npm_step.

/// The variable that names the folder integration tests may write in.
const TEST_ROOT_VARIABLE: &str = "CANDOR_TEST_ROOT";

/// Without `CANDOR_TEST_ROOT` the temp-tree tests return early and report ok: a CI build
/// fails, a local run lists the gap as skipped so "every gate passed" is never printed.
fn check_test_root(skipped: &mut Vec<String>) -> Result<(), XtaskError> {
    let has_test_root = std::env::var_os(TEST_ROOT_VARIABLE).is_some_and(|root| !root.is_empty());

    if has_test_root {
        Ok(())
    } else if is_ci_build() {
        Err(XtaskError::Usage(format!(
            "{TEST_ROOT_VARIABLE} must be set on a CI build: the temp-tree tests need it"
        )))
    } else {
        skipped.push(format!(
            "temp-tree tests: {TEST_ROOT_VARIABLE} is not set, so they returned early"
        ));
        Ok(())
    } // End of if has_test_root.
} // End of fn check_test_root.

/// True on a CI build (`CI=true`, or `TF_BUILD` set by Azure Pipelines).
fn is_ci_build() -> bool {
    let is_generic_ci = std::env::var("CI").is_ok_and(|value| value.eq_ignore_ascii_case("true"));
    let is_azure = std::env::var_os("TF_BUILD").is_some();

    is_generic_ci || is_azure
} // End of fn is_ci_build.

/// Prints the result and every skipped gate.
fn print_summary(skipped: &[String]) {
    let is_complete = skipped.is_empty();

    if is_complete {
        println!("ci: every gate passed");
    } else {
        println!("ci: the gates that ran passed; SKIPPED:");

        for reason in skipped {
            println!("  SKIPPED {reason}");
        } // End of for skipped.
    } // End of if is_complete.
} // End of fn print_summary.

/// The usage text of `recovery-metrics`.
const METRICS_USAGE: &str = "usage: cargo xtask recovery-metrics [--out DIR]";

/// The variable the metrics test reads for its output folder.
const METRICS_DIR_VARIABLE: &str = "CANDOR_METRICS_DIR";

/// Runs the recovery harness test with `CANDOR_METRICS_DIR` set, so it writes
/// `recovery-metrics.json`.
pub fn recovery_metrics(args: &[String]) -> Result<(), XtaskError> {
    let folder: String = metrics_folder(args)?;
    let step: Step = Step::cargo(
        "recovery metrics",
        &[
            "test",
            "-p",
            "candor-core",
            "--test",
            "p4_recovery_metrics",
            "--all-features",
        ],
    )
    .env(METRICS_DIR_VARIABLE, &folder);

    run::run_step(&step)?;
    println!("recovery metrics written to {folder}");
    Ok(())
} // End of fn recovery_metrics.

/// The output folder: `--out DIR`, else `CARGO_TARGET_DIR`, else `<workspace>/target`.
fn metrics_folder(args: &[String]) -> Result<String, XtaskError> {
    match args {
        [] => default_metrics_folder(),
        [flag, folder] if is_out_flag(flag) => Ok(folder.clone()),
        _ => Err(XtaskError::Usage(METRICS_USAGE.to_owned())),
    } // End of match args.
} // End of fn metrics_folder.

/// True for the `--out` flag.
fn is_out_flag(flag: &str) -> bool {
    flag == "--out"
} // End of fn is_out_flag.

/// `CARGO_TARGET_DIR` when set, else `<workspace>/target`; a folder name that is not Unicode
/// is refused rather than converted lossily.
fn default_metrics_folder() -> Result<String, XtaskError> {
    let folder: PathBuf = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| run::workspace_root().join("target"), PathBuf::from);

    folder.into_os_string().into_string().map_err(|_| {
        XtaskError::Usage(format!("the target folder is not Unicode; {METRICS_USAGE}"))
    })
} // End of fn default_metrics_folder.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontend_steps_run_in_the_frontend_folder_and_fail_on_high_advisories() {
        let step = npm_step("frontend advisories", &["audit", "--audit-level=high"]);
        let scripts: Vec<&str> = FRONTEND_STEPS.iter().map(|(name, _)| *name).collect();

        assert_eq!(step.program, npm());
        assert_eq!(
            step.args,
            ["--prefix", FRONTEND_DIR, "audit", "--audit-level=high"]
        );
        assert_eq!(scripts.first(), Some(&"frontend install"));
        assert_eq!(scripts.len(), 6);
    } // End of fn frontend_steps_run_in_the_frontend_folder_and_fail_on_high_advisories.

    #[test]
    fn metrics_folder_reads_out_and_refuses_other_arguments() {
        let out: Vec<String> = vec!["--out".to_owned(), "D:/metrics".to_owned()];
        let wrong: Vec<String> = vec!["--folder".to_owned(), "x".to_owned()];
        let extra: Vec<String> = vec!["--out".to_owned()];

        assert_eq!(metrics_folder(&out).unwrap(), "D:/metrics");
        assert!(metrics_folder(&wrong).is_err());
        assert!(metrics_folder(&extra).is_err());
        assert!(metrics_folder(&[]).is_ok());
    } // End of fn metrics_folder_reads_out_and_refuses_other_arguments.
} // End of mod tests.
