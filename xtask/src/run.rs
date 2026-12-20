//! Running external commands from the workspace root, and the xtask error type.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A failed xtask.
#[derive(Debug, thiserror::Error)]
pub enum XtaskError {
    /// The command line was not understood.
    #[error("{0}")]
    Usage(String),
    /// A program could not be started.
    #[error("could not start {program}")]
    Spawn {
        /// The program.
        program: String,
        /// Why it could not start.
        #[source]
        source: std::io::Error,
    },
    /// A step ran and failed.
    #[error("step {step:?} failed with exit code {code:?}")]
    StepFailed {
        /// The step name.
        step: String,
        /// The exit code, when the process exited normally.
        code: Option<i32>,
    },
    /// `cargo metadata` output did not have the expected shape.
    #[error("unexpected cargo metadata: {0}")]
    Metadata(String),
    /// A structural check found violations.
    #[error("{check} failed:\n  {}", .violations.join("\n  "))]
    Check {
        /// The check name.
        check: &'static str,
        /// One line per violation.
        violations: Vec<String>,
    },
    /// A file could not be read.
    #[error("could not read {}", .path.display())]
    Io {
        /// The file or folder.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A tool the task needs is not available here; the message says how to enable it.
    #[error("{what}: {why}. {how}")]
    Limitation {
        /// What cannot run.
        what: String,
        /// Why.
        why: String,
        /// How to enable it.
        how: String,
    },
} // End of enum XtaskError.

/// The workspace root (the folder holding the workspace `Cargo.toml`).
pub fn workspace_root() -> PathBuf {
    let manifest_dir: &Path = Path::new(env!("CARGO_MANIFEST_DIR"));

    manifest_dir.parent().unwrap_or(manifest_dir).to_path_buf()
} // End of fn workspace_root.

/// The cargo executable that started this task (falls back to `cargo` on the PATH).
pub fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
} // End of fn cargo.

/// One command to run from the workspace root.
#[derive(Debug, Clone)]
pub struct Step {
    /// A short name shown in the log and in errors.
    pub name: String,
    /// The program.
    pub program: String,
    /// Its arguments, passed one by one (never through a shell).
    pub args: Vec<String>,
    /// Extra environment variables.
    pub envs: Vec<(String, String)>,
} // End of struct Step.

impl Step {
    /// A cargo step with the given arguments.
    pub fn cargo(name: &str, args: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            program: cargo(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            envs: Vec::new(),
        }
    } // End of fn cargo.

    /// Adds one environment variable.
    pub fn env(mut self, name: &str, value: &str) -> Self {
        self.envs.push((name.to_owned(), value.to_owned()));
        self
    } // End of fn env.
} // End of impl Step.

/// Runs a step with inherited output and fails on a non-zero exit.
pub fn run_step(step: &Step) -> Result<(), XtaskError> {
    println!("==> {}", step.name);

    let status = Command::new(&step.program)
        .args(&step.args)
        .envs(step.envs.iter().map(|(name, value)| (name, value)))
        .current_dir(workspace_root())
        .status()
        .map_err(|source| XtaskError::Spawn {
            program: step.program.clone(),
            source,
        })?;

    if status.success() {
        Ok(())
    } else {
        Err(XtaskError::StepFailed {
            step: step.name.clone(),
            code: status.code(),
        })
    } // End of if success.
} // End of fn run_step.

/// Runs a program quietly and returns its standard output when it succeeds.
pub fn capture(program: &str, args: &[&str]) -> Result<String, XtaskError> {
    let output = Command::new(program)
        .args(args)
        .current_dir(workspace_root())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|source| XtaskError::Spawn {
            program: program.to_owned(),
            source,
        })?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(XtaskError::StepFailed {
            step: format!("{program} {}", args.join(" ")),
            code: output.status.code(),
        })
    } // End of if success.
} // End of fn capture.

/// True when `program args` starts and exits successfully (used to detect optional tools).
pub fn is_available(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
} // End of fn is_available.
