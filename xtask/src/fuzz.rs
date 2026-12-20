//! `cargo xtask fuzz [--seconds N]`: runs every target in `fuzz/fuzz_targets` with cargo-fuzz
//! inside the `rust:1` Linux container (cargo-fuzz does not support Windows), N seconds per
//! target. Each run starts from a copy of `fuzz/corpus/<target>`, so the committed corpus is
//! not changed; crashes are written to `fuzz/artifacts/<target>/`.

use std::path::{Path, PathBuf};

use crate::run::{self, Step, XtaskError};

/// Seconds per target when `--seconds` is not given.
const DEFAULT_SECONDS: u64 = 60;

/// The container image.
const IMAGE: &str = "rust:1";

/// Named volumes caching the nightly toolchain, cargo-fuzz and build output between runs.
const CACHE_VOLUMES: [&str; 3] = [
    "candor-fuzz-rustup:/usr/local/rustup",
    "candor-fuzz-cargo:/usr/local/cargo",
    "candor-fuzz-target:/fuzz-target",
];

/// Runs the fuzz targets, or explains why it cannot.
pub fn run(args: &[String]) -> Result<(), XtaskError> {
    let seconds: u64 = parse_seconds(args)?;
    let root: PathBuf = run::workspace_root();
    let targets: Vec<String> = list_targets(&root.join("fuzz").join("fuzz_targets"))?;
    let has_targets = !targets.is_empty();

    if !has_targets {
        println!("fuzz: no targets in fuzz/fuzz_targets yet; nothing to run");
        return Ok(());
    } // End of if not has_targets.

    require_docker()?;
    run::run_step(&docker_step(&root, &targets, seconds))
} // End of fn run.

/// Reads `--seconds N` (the only option).
fn parse_seconds(args: &[String]) -> Result<u64, XtaskError> {
    match args {
        [] => Ok(DEFAULT_SECONDS),
        [flag, value] if flag == "--seconds" => value
            .parse::<u64>()
            .ok()
            .filter(|seconds| *seconds > 0)
            .ok_or_else(|| {
                XtaskError::Usage(format!(
                    "--seconds needs a positive whole number, got {value:?}"
                ))
            }),
        _ => Err(XtaskError::Usage(
            "usage: cargo xtask fuzz [--seconds N]".to_owned(),
        )),
    } // End of match args.
} // End of fn parse_seconds.

/// The target names (file stems of `*.rs`), sorted; names must be `[a-z0-9_]+`.
fn list_targets(folder: &Path) -> Result<Vec<String>, XtaskError> {
    let entries = std::fs::read_dir(folder).map_err(|source| XtaskError::Io {
        path: folder.to_path_buf(),
        source,
    })?;
    let mut targets: Vec<String> = Vec::new();

    for entry in entries {
        let path: PathBuf = entry
            .map_err(|source| XtaskError::Io {
                path: folder.to_path_buf(),
                source,
            })?
            .path();
        let is_rust = path.extension().is_some_and(|extension| extension == "rs");

        if is_rust {
            targets.push(target_name(&path)?);
        } // End of if is_rust.
    } // End of for entries.

    targets.sort();
    Ok(targets)
} // End of fn list_targets.

/// The target name of one fuzz source file, refused unless it is `[a-z0-9_]+` (it is placed in
/// a shell script inside the container).
fn target_name(path: &Path) -> Result<String, XtaskError> {
    let stem: String = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let is_safe = !stem.is_empty()
        && stem.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        });

    if is_safe {
        Ok(stem)
    } else {
        Err(XtaskError::Usage(format!(
            "fuzz target file {} must be named [a-z0-9_]+.rs",
            path.display()
        )))
    } // End of if is_safe.
} // End of fn target_name.

/// Fails with a limitation when Docker cannot run containers here.
fn require_docker() -> Result<(), XtaskError> {
    let has_docker = run::is_available("docker", &["version", "--format", "{{.Server.Version}}"]);

    if has_docker {
        Ok(())
    } else {
        Err(XtaskError::Limitation {
            what: "fuzz targets cannot run here".to_owned(),
            why: "Docker is not available (docker version failed), and cargo-fuzz needs Linux"
                .to_owned(),
            how: "Start Docker Desktop and run cargo xtask fuzz again, or let the CI fuzz job run them"
                .to_owned(),
        })
    } // End of if has_docker.
} // End of fn require_docker.

/// The `docker run` step for all targets.
fn docker_step(root: &Path, targets: &[String], seconds: u64) -> Step {
    let mount: String = format!("type=bind,source={},target=/work", root.display());
    let script: String = container_script(targets, seconds);
    let mut args: Vec<String> = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--mount".to_owned(),
        mount,
    ];

    for volume in CACHE_VOLUMES {
        args.push("-v".to_owned());
        args.push(volume.to_owned());
    } // End of for volume.

    args.extend(
        [
            "-e",
            "CARGO_TARGET_DIR=/fuzz-target",
            "-w",
            "/work",
            IMAGE,
            "bash",
            "-c",
        ]
        .map(str::to_owned),
    );
    args.push(script);

    Step {
        name: format!("fuzz {} target(s), {seconds} s each", targets.len()),
        program: "docker".to_owned(),
        args,
        envs: Vec::new(),
    }
} // End of fn docker_step.

/// The shell script run inside the container.
fn container_script(targets: &[String], seconds: u64) -> String {
    let names: String = targets.join(" ");

    format!(
        "set -eu; \
         rustup toolchain install nightly --profile minimal; \
         cargo +nightly fuzz --version >/dev/null 2>&1 || cargo install cargo-fuzz --locked; \
         for t in {names}; do \
           mkdir -p /work/fuzz/corpus/$t /work/fuzz/artifacts/$t; \
           rm -rf /tmp/corpus-$t; cp -r /work/fuzz/corpus/$t /tmp/corpus-$t; \
           cargo +nightly fuzz run $t /tmp/corpus-$t -- -max_total_time={seconds} \
             -artifact_prefix=/work/fuzz/artifacts/$t/; \
         done"
    )
} // End of fn container_script.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_default_and_validation() {
        assert_eq!(parse_seconds(&[]).unwrap(), DEFAULT_SECONDS);
        assert_eq!(
            parse_seconds(&["--seconds".to_owned(), "5".to_owned()]).unwrap(),
            5
        );
        assert!(parse_seconds(&["--seconds".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_seconds(&["--other".to_owned()]).is_err());
    } // End of fn seconds_default_and_validation.

    #[test]
    fn unsafe_target_names_are_refused() {
        assert!(target_name(Path::new("fuzz_targets/lnk.rs")).is_ok());
        assert!(target_name(Path::new("fuzz_targets/a;rm -rf.rs")).is_err());
    } // End of fn unsafe_target_names_are_refused.

    #[test]
    fn script_runs_each_target_time_boxed() {
        let script = container_script(&["lnk".to_owned(), "gpu_instance".to_owned()], 30);

        assert!(script.contains("for t in lnk gpu_instance;"));
        assert!(script.contains("-max_total_time=30"));
    } // End of fn script_runs_each_target_time_boxed.
} // End of mod tests.
