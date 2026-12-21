//! `cargo xtask fuzz [--seconds N]`: runs every target in `fuzz/fuzz_targets` with cargo-fuzz
//! inside a Linux container (cargo-fuzz does not support Windows), N seconds per target. The
//! image, the dated nightly toolchain and the cargo-fuzz version come from `ci/tools.toml`
//! `[fuzz]`, the pins the CI fuzz job reads too. Each run starts from a copy of
//! `fuzz/corpus/<target>`, so the committed corpus is not changed; crashes are written to
//! `fuzz/artifacts/<target>/`.

use std::path::{Path, PathBuf};

use crate::run::{self, Step, XtaskError};

/// Seconds per target when `--seconds` is not given.
const DEFAULT_SECONDS: u64 = 60;

/// The pinned tool versions, relative to the workspace root (also read by `ci.rs` for the
/// install hints).
pub(crate) const TOOLS_FILE: &str = "ci/tools.toml";

/// The `ci/tools.toml` section holding the fuzz pins.
const FUZZ_SECTION: &str = "fuzz";

/// Named volumes caching the nightly toolchain and cargo-fuzz, as (name prefix, mount path).
/// Each name ends with the image, so a newly pinned image never reuses an old image's
/// toolchains.
const TOOLCHAIN_VOLUMES: [(&str, &str); 2] = [
    ("candor-fuzz-rustup", "/usr/local/rustup"),
    ("candor-fuzz-cargo", "/usr/local/cargo"),
];

/// The named volume caching build output between runs (cargo rebuilds when rustc changes).
const TARGET_VOLUME: &str = "candor-fuzz-target:/fuzz-target";

/// The fuzz pins from `ci/tools.toml` `[fuzz]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FuzzPins {
    /// The container image, e.g. `rust:1.100.1-bookworm`.
    image: String,
    /// The dated nightly toolchain, e.g. `nightly-2026-12-15`.
    nightly: String,
    /// The cargo-fuzz version, e.g. `0.13.2`.
    cargo_fuzz: String,
} // End of struct FuzzPins.

/// Runs the fuzz targets, or explains why it cannot.
pub fn run(args: &[String]) -> Result<(), XtaskError> {
    let seconds: u64 = parse_seconds(args)?;
    let root: PathBuf = run::workspace_root();
    let targets: Vec<String> = list_targets(&root.join("fuzz").join("fuzz_targets"))?;
    let has_targets = !targets.is_empty();

    if has_targets {
        let pins: FuzzPins = read_pins(&root)?;

        require_docker()?;
        let step: Step = docker_step(&root, &targets, seconds, &pins);

        run::run_step(&step)
    } else {
        println!("fuzz: no targets in fuzz/fuzz_targets yet; nothing to run");
        Ok(())
    } // End of if has_targets.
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

/// Reads the fuzz pins from `ci/tools.toml` under the workspace root.
fn read_pins(root: &Path) -> Result<FuzzPins, XtaskError> {
    let path: PathBuf = root.join(TOOLS_FILE);
    let text: String = std::fs::read_to_string(&path).map_err(|source| XtaskError::Io {
        path: path.clone(),
        source,
    })?;

    parse_pins(&text)
} // End of fn read_pins.

/// The `[fuzz]` pins of a tools file. Each one must be present and made of safe characters,
/// because it is placed in the shell script run inside the container.
fn parse_pins(text: &str) -> Result<FuzzPins, XtaskError> {
    let image: Result<String, String> = required_pin(text, "image", is_image_reference);
    let nightly: Result<String, String> = required_pin(text, "nightly", is_nightly_name);
    let cargo_fuzz: Result<String, String> = required_pin(text, "cargo-fuzz", is_version);

    match (image, nightly, cargo_fuzz) {
        (Ok(image), Ok(nightly), Ok(cargo_fuzz)) => Ok(FuzzPins {
            image,
            nightly,
            cargo_fuzz,
        }),
        (image, nightly, cargo_fuzz) => {
            let violations: Vec<String> = [image.err(), nightly.err(), cargo_fuzz.err()]
                .into_iter()
                .flatten()
                .collect();

            Err(XtaskError::Check {
                check: TOOLS_FILE,
                violations,
            })
        }
    } // End of match pins.
} // End of fn parse_pins.

/// One `[fuzz]` value, or the violation saying why it cannot be used.
fn required_pin(text: &str, key: &str, is_valid: fn(&str) -> bool) -> Result<String, String> {
    match pin_value(text, FUZZ_SECTION, key) {
        Some(value) if is_valid(value) => Ok(value.to_owned()),
        Some(value) => Err(format!(
            "[{FUZZ_SECTION}] {key} = {value:?} has characters outside the allowed set"
        )),
        None => Err(format!("[{FUZZ_SECTION}] {key} is missing")),
    } // End of match value.
} // End of fn required_pin.

/// The value of `key = "value"` in `[section]` of the tools file, or `None`. The file keeps to
/// a TOML subset (section headers, double-quoted string pairs and full-line `#` comments), so
/// no TOML parser is needed. `ci.rs` reads the `[cargo-tools]` pins through it too.
pub(crate) fn pin_value<'a>(text: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut current_section: Option<&'a str> = None;

    'found: {
        for line in text.lines().map(str::trim) {
            let is_in_section = current_section == Some(section);

            if let Some(name) = section_header(line) {
                current_section = Some(name);
            } else if let Some(value) = pair_value(line, key).filter(|_| is_in_section) {
                break 'found Some(value);
            } // End of if line kind.
        } // End of for line.

        None
    } // End of block 'found.
} // End of fn pin_value.

/// The name of a `[name]` header line, or `None`.
fn section_header(line: &str) -> Option<&str> {
    line.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
} // End of fn section_header.

/// The value of a `key = "value"` line for this key, or `None` (another key, a comment or a
/// value that is not a double-quoted string).
fn pair_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let (name, value) = line.split_once('=')?;
    let is_key = name.trim() == key;
    let inner: Option<&'a str> = value
        .trim()
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));

    inner.filter(|_| is_key)
} // End of fn pair_value.

/// Whether a pin is a non-empty run of ASCII letters, digits and the `extra` characters.
fn is_made_of(value: &str, extra: &[char]) -> bool {
    let is_empty = value.is_empty();
    let has_only_allowed = value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || extra.contains(&character));

    !is_empty && has_only_allowed
} // End of fn is_made_of.

/// Whether a pin is an image reference (`name:tag` or `name@sha256:digest`).
fn is_image_reference(value: &str) -> bool {
    is_made_of(value, &['.', ':', '/', '-', '_', '@'])
} // End of fn is_image_reference.

/// Whether a pin is a dated nightly toolchain name (`nightly-YYYY-MM-DD`).
fn is_nightly_name(value: &str) -> bool {
    let is_nightly = value.starts_with("nightly-");
    let is_safe = is_made_of(value, &['-']);

    is_nightly && is_safe
} // End of fn is_nightly_name.

/// Whether a pin is a version made of digits and dots.
fn is_version(value: &str) -> bool {
    is_made_of(value, &['.'])
} // End of fn is_version.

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
fn docker_step(root: &Path, targets: &[String], seconds: u64, pins: &FuzzPins) -> Step {
    let mount: String = format!("type=bind,source={},target=/work", root.display());
    let script: String = container_script(targets, seconds, pins);
    let volume_suffix: String = volume_name_part(&pins.image);
    let image: String = pins.image.clone();
    let mut args: Vec<String> = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--mount".to_owned(),
        mount,
    ];

    for (name, mount_path) in TOOLCHAIN_VOLUMES {
        let volume: String = format!("{name}-{volume_suffix}:{mount_path}");

        args.push("-v".to_owned());
        args.push(volume);
    } // End of for toolchain volume.

    args.extend(
        [
            "-v",
            TARGET_VOLUME,
            "-e",
            "CARGO_TARGET_DIR=/fuzz-target",
            "-w",
            "/work",
        ]
        .map(str::to_owned),
    );
    args.push(image);
    args.extend(["bash", "-c"].map(str::to_owned));
    args.push(script);

    Step {
        name: format!("fuzz {} target(s), {seconds} s each", targets.len()),
        program: "docker".to_owned(),
        args,
        envs: Vec::new(),
    }
} // End of fn docker_step.

/// The image as part of a Docker volume name (`rust:1.100.1-bookworm` becomes
/// `rust-1.100.1-bookworm`).
fn volume_name_part(image: &str) -> String {
    image.chars().map(volume_character).collect()
} // End of fn volume_name_part.

/// A character kept in a volume name, or `-` for one Docker refuses there.
fn volume_character(character: char) -> char {
    let is_allowed = character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_');

    if is_allowed { character } else { '-' } // End of if is_allowed.
} // End of fn volume_character.

/// The shell script run inside the container: installs the pinned nightly and cargo-fuzz (the
/// latter built with the pinned nightly, as the CI fuzz job does), then fuzzes each target for
/// `seconds`.
fn container_script(targets: &[String], seconds: u64, pins: &FuzzPins) -> String {
    let names: String = targets.join(" ");
    let nightly: &str = &pins.nightly;
    let cargo_fuzz: &str = &pins.cargo_fuzz;

    format!(
        "set -eu; \
         rustup toolchain install {nightly} --profile minimal; \
         [ \"$(cargo +{nightly} fuzz --version 2>/dev/null || true)\" = \"cargo-fuzz {cargo_fuzz}\" ] \
           || cargo +{nightly} install cargo-fuzz --locked --version {cargo_fuzz}; \
         for t in {names}; do \
           mkdir -p /work/fuzz/corpus/$t /work/fuzz/artifacts/$t; \
           rm -rf /tmp/corpus-$t; cp -r /work/fuzz/corpus/$t /tmp/corpus-$t; \
           cargo +{nightly} fuzz run $t /tmp/corpus-$t -- -max_total_time={seconds} \
             -artifact_prefix=/work/fuzz/artifacts/$t/; \
         done"
    )
} // End of fn container_script.

#[cfg(test)]
mod tests {
    use super::*;

    /// A tools file with the same key in another section, comments and blank lines.
    const SAMPLE: &str = "# pins\n\
        [cargo-tools]\n\
        nightly = \"nightly-1999-01-01\"\n\
        \n\
        [fuzz]\n\
        # image = \"commented:out\"\n\
        nightly = \"nightly-2026-12-15\"\n\
        cargo-fuzz = \"0.13.2\"\n\
        image = \"rust:1.100.1-bookworm\"\n\
        \n\
        [nsis]\n\
        version = \"3.13\"\n";

    fn sample_pins() -> FuzzPins {
        FuzzPins {
            image: "rust:1.100.1-bookworm".to_owned(),
            nightly: "nightly-2026-12-15".to_owned(),
            cargo_fuzz: "0.13.2".to_owned(),
        }
    } // End of fn sample_pins.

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
    fn pins_come_from_the_fuzz_section_only() {
        assert_eq!(parse_pins(SAMPLE).unwrap(), sample_pins());
    } // End of fn pins_come_from_the_fuzz_section_only.

    #[test]
    fn missing_or_unsafe_pins_are_refused() {
        let without_image = SAMPLE.replace("image = \"rust:1.100.1-bookworm\"\n", "");
        let with_injection = SAMPLE.replace("\"0.13.2\"", "\"0.13.2; rm -rf /\"");
        let missing = parse_pins(&without_image).unwrap_err();
        let unsafe_value = parse_pins(&with_injection).unwrap_err();

        assert!(matches!(
            missing,
            XtaskError::Check { ref violations, .. }
                if violations.len() == 1 && violations[0].contains("image is missing")
        ));
        assert!(matches!(
            unsafe_value,
            XtaskError::Check { ref violations, .. }
                if violations.len() == 1 && violations[0].contains("cargo-fuzz")
        ));
        assert!(!is_nightly_name("nightly"));
        assert!(!is_nightly_name("stable-2026-12-15"));
    } // End of fn missing_or_unsafe_pins_are_refused.

    #[test]
    fn committed_tools_file_has_the_fuzz_pins() {
        let pins = read_pins(&run::workspace_root()).unwrap();

        assert!(pins.nightly.starts_with("nightly-20"));
        assert!(pins.image.starts_with("rust:"));
    } // End of fn committed_tools_file_has_the_fuzz_pins.

    #[test]
    fn unsafe_target_names_are_refused() {
        assert!(target_name(Path::new("fuzz_targets/lnk.rs")).is_ok());
        assert!(target_name(Path::new("fuzz_targets/a;rm -rf.rs")).is_err());
    } // End of fn unsafe_target_names_are_refused.

    #[test]
    fn script_runs_each_target_time_boxed_with_the_pins() {
        let script = container_script(
            &["lnk".to_owned(), "gpu_instance".to_owned()],
            30,
            &sample_pins(),
        );

        assert!(script.contains("for t in lnk gpu_instance;"));
        assert!(script.contains("-max_total_time=30"));
        assert!(script.contains("rustup toolchain install nightly-2026-12-15 --profile minimal;"));
        assert!(
            script.contains(
                "cargo +nightly-2026-12-15 install cargo-fuzz --locked --version 0.13.2;"
            )
        );
        assert!(script.contains("cargo +nightly-2026-12-15 fuzz run $t"));
    } // End of fn script_runs_each_target_time_boxed_with_the_pins.

    #[test]
    fn docker_step_uses_the_pinned_image_and_per_image_volumes() {
        let step = docker_step(
            Path::new("work-root"),
            &["lnk".to_owned()],
            5,
            &sample_pins(),
        );

        assert!(step.args.contains(&"rust:1.100.1-bookworm".to_owned()));
        assert!(
            step.args
                .contains(&"candor-fuzz-rustup-rust-1.100.1-bookworm:/usr/local/rustup".to_owned())
        );
        assert!(step.args.contains(&TARGET_VOLUME.to_owned()));
    } // End of fn docker_step_uses_the_pinned_image_and_per_image_volumes.
} // End of mod tests.
