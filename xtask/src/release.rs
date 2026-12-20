//! `cargo xtask release [--out DIR]`: the release job's steps (PLAN.md "Distribution, signing
//! and security software"), on Windows, in this order:
//!
//! 1. `npm ci`, `npm run build` and `npm run check:dist` in `crates/candor-gui/frontend`.
//! 2. `tauri build --bundles nsis -- --locked` in `crates/candor-gui` (current-user NSIS
//!    installer, `candor-gui.exe` with its VERSIONINFO from `tauri.conf.json`).
//! 3. `cargo build --release --locked -p candor-cli -p candor-elevated`.
//! 4. Signing, only when `CANDOR_SIGN_COMMAND` is set: Tauri signs `candor-gui.exe` and the
//!    installer through its `signCommand` (given on the command line, never written to a
//!    file), this task signs `candor.exe` and `candor-elevated.exe`; then `signtool verify /pa`
//!    on all four.
//! 5. `cargo fetch --locked`, then the license report with `cargo about generate --frozen`.
//! 6. The portable folder (three executables, `licenses\`, `portable.marker`), zipped with the
//!    Windows `tar.exe`.
//! 7. The SBOM per shipped package with `cargo cyclonedx`.
//! 8. `SHA256SUMS.txt` over every published file, computed with `certutil -hashfile`.
//!
//! Missing tools are named before anything builds; nothing is installed. The output folder
//! must be new or empty. Installing, uninstalling and verifying on a clean machine belong to
//! the release VM job (listed at the end of the run), never to a developer's PC.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::run::{self, Step, XtaskError};

/// The usage text of this command.
const USAGE: &str = "usage: cargo xtask release [--out DIR]";

/// The variable holding the signing command (program and arguments, `%1` = the file).
const SIGN_COMMAND_VARIABLE: &str = "CANDOR_SIGN_COMMAND";

/// The optional variable naming `signtool.exe` when it is not on the PATH.
const SIGNTOOL_VARIABLE: &str = "CANDOR_SIGNTOOL";

/// The token replaced by the path of the file to sign.
const FILE_PLACEHOLDER: &str = "%1";

/// The product name (`productName` in `tauri.conf.json`).
const PRODUCT_NAME: &str = "Candor";

/// The workspace version (every crate inherits it).
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The GUI crate folder, relative to the workspace root.
const GUI_DIR: &str = "crates/candor-gui";

/// The frontend folder, relative to the workspace root.
const FRONTEND_DIR: &str = "crates/candor-gui/frontend";

/// The Tauri CLI entry script installed by `npm ci`, relative to the workspace root.
const TAURI_CLI_SCRIPT: &str = "crates/candor-gui/frontend/node_modules/@tauri-apps/cli/tauri.js";

/// The command-line executable.
const CLI_EXE: &str = "candor.exe";

/// The GUI executable.
const GUI_EXE: &str = "candor-gui.exe";

/// The elevated helper executable.
const ELEVATED_EXE: &str = "candor-elevated.exe";

/// The executables in the portable zip, in this order.
const PORTABLE_EXECUTABLES: [&str; 3] = [CLI_EXE, GUI_EXE, ELEVATED_EXE];

/// The packages whose binaries ship (each gets an SBOM).
const SHIPPED_PACKAGES: [&str; 3] = ["candor-cli", "candor-gui", "candor-elevated"];

/// The marker that selects portable mode (`candor_core::data_location::PORTABLE_MARKER`).
const PORTABLE_MARKER: &str = "portable.marker";

/// The marker's content: a note for whoever opens it.
const MARKER_TEXT: &str = "Candor portable mode: with this file beside the executables, \
settings, logs and history are kept in the data folder here instead of %LOCALAPPDATA%\\Candor.\r\n";

/// The licenses folder inside the portable folder.
const LICENSES_DIR: &str = "licenses";

/// The license report file name.
const LICENSE_REPORT: &str = "THIRD-PARTY-LICENSES.html";

/// The SBOM folder inside the output folder.
const SBOM_DIR: &str = "sbom";

/// The file name ending of a CycloneDX JSON SBOM.
const SBOM_SUFFIX: &str = ".cdx.json";

/// The hash list file name.
const SUMS_FILE: &str = "SHA256SUMS.txt";

/// The checks that need a clean machine and belong to the release VM job.
const VM_ONLY_CHECKS: [&str; 5] = [
    "silent install and uninstall of the NSIS installer (current user, no admin prompt)",
    "signtool verify /pa on every executable and the installer on a clean machine",
    "VERSIONINFO strings and manifest levels (asInvoker; the helper requireAdministrator)",
    "portable.marker moves the data folder, WebView2 data too (portable zip, clean profile)",
    "no network request at GUI start-up (outbound firewall rule on the VM)",
];

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReleaseOptions {
    /// `--out DIR`, or `None` for `<target dir>\candor-release-<version>`.
    out: Option<PathBuf>,
} // End of struct ReleaseOptions.

/// The signing command from `CANDOR_SIGN_COMMAND`, split into program and arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SignCommand {
    /// The program.
    program: String,
    /// Its arguments, with [`FILE_PLACEHOLDER`] where the file goes.
    args: Vec<String>,
} // End of struct SignCommand.

impl SignCommand {
    /// The arguments with every [`FILE_PLACEHOLDER`] token replaced by `file`.
    fn args_for(&self, file: &str) -> Vec<String> {
        self.args
            .iter()
            .map(|arg| replace_placeholder(arg, file))
            .collect()
    } // End of fn args_for.

    /// The Tauri `--config` JSON that makes `tauri build` sign the GUI and its installer.
    fn tauri_config(&self) -> String {
        let mut command = serde_json::Map::new();

        command.insert("cmd".to_owned(), Value::from(self.program.as_str()));
        command.insert("args".to_owned(), Value::from(self.args.clone()));

        let windows: Value = object("signCommand", Value::Object(command));
        let config: Value = object("bundle", object("windows", windows));

        config.to_string()
    } // End of fn tauri_config.
} // End of impl SignCommand.

/// What `cargo metadata` says about the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Workspace {
    /// The cargo target folder.
    target_dir: PathBuf,
    /// Each workspace package: name and folder.
    packages: Vec<(String, PathBuf)>,
} // End of struct Workspace.

/// One external tool and how to tell it is there.
struct Tool {
    /// The name shown when it is missing.
    name: &'static str,
    /// The program to start.
    program: String,
    /// The probe arguments.
    probe: Vec<&'static str>,
    /// True when the probe must exit with success (else starting is enough).
    must_succeed: bool,
} // End of struct Tool.

/// Runs the release steps.
///
/// # Errors
///
/// [`XtaskError::Usage`] for bad arguments or a non-empty output folder,
/// [`XtaskError::Limitation`] when not on Windows or a tool is missing, and the failing step's
/// error otherwise.
pub fn run(args: &[String]) -> Result<(), XtaskError> {
    let is_help = args.iter().any(|arg| arg == "--help" || arg == "-h");

    if is_help {
        println!("{USAGE}");
        return Ok(());
    } // End of if is_help.

    let options: ReleaseOptions = parse_options(args)?;

    require_windows()?;

    let signer: Option<SignCommand> = sign_command_from_env()?;

    check_tools(signer.is_some())?;

    let workspace: Workspace = workspace_metadata()?;
    let out: PathBuf = options
        .out
        .unwrap_or_else(|| default_out_dir(&workspace.target_dir));

    prepare_out_dir(&out)?;
    build_frontend()?;
    build_gui(signer.as_ref())?;
    build_cli_and_helper()?;

    let release_dir: PathBuf = workspace.target_dir.join("release");
    let installer: PathBuf = installer_path(&release_dir);

    require_files(&release_executables(&release_dir), &installer)?;
    sign_and_verify(signer.as_ref(), &release_dir, &installer)?;

    let published: Vec<PathBuf> = assemble(&workspace, &release_dir, &installer, &out)?;

    write_sums(&out, &published)?;
    print_summary(&out, &published, signer.is_some());
    Ok(())
} // End of fn run.

/// Parses `[--out DIR]`.
fn parse_options(args: &[String]) -> Result<ReleaseOptions, XtaskError> {
    match args {
        [] => Ok(ReleaseOptions { out: None }),
        [flag, folder] if is_out_argument(flag, folder) => Ok(ReleaseOptions {
            out: Some(PathBuf::from(folder)),
        }),
        _ => Err(XtaskError::Usage(USAGE.to_owned())),
    } // End of match args.
} // End of fn parse_options.

/// True for `--out` followed by a non-empty folder.
fn is_out_argument(flag: &str, folder: &str) -> bool {
    flag == "--out" && !folder.trim().is_empty()
} // End of fn is_out_argument.

/// Release builds (NSIS, `certutil`, the Windows `tar.exe`) run on Windows only.
fn require_windows() -> Result<(), XtaskError> {
    let is_windows = cfg!(windows);

    if is_windows {
        return Ok(());
    } // End of if is_windows.

    Err(XtaskError::Limitation {
        what: "cargo xtask release".to_owned(),
        why: "the installer, the zip and the hash list are built with Windows tools".to_owned(),
        how: "run it on Windows (the release job's windows image)".to_owned(),
    })
} // End of fn require_windows.

/// The signing command, when `CANDOR_SIGN_COMMAND` is set and not empty.
fn sign_command_from_env() -> Result<Option<SignCommand>, XtaskError> {
    let Some(raw) = std::env::var_os(SIGN_COMMAND_VARIABLE) else {
        return Ok(None);
    }; // End of let-else raw.

    let text: String = raw
        .into_string()
        .map_err(|_| XtaskError::Usage(format!("{SIGN_COMMAND_VARIABLE} is not valid Unicode")))?;
    let is_blank = text.trim().is_empty();

    if is_blank {
        return Ok(None);
    } // End of if is_blank.

    parse_sign_command(&text).map(Some)
} // End of fn sign_command_from_env.

/// Splits the signing command and requires the [`FILE_PLACEHOLDER`] token.
fn parse_sign_command(text: &str) -> Result<SignCommand, XtaskError> {
    let words: Vec<String> = split_command_line(text)?;
    let Some((program, args)) = words.split_first() else {
        return Err(XtaskError::Usage(format!(
            "{SIGN_COMMAND_VARIABLE} is empty"
        )));
    }; // End of let-else program.
    let has_placeholder = args.iter().any(|arg| arg.contains(FILE_PLACEHOLDER));

    if !has_placeholder {
        return Err(XtaskError::Usage(format!(
            "{SIGN_COMMAND_VARIABLE} needs a {FILE_PLACEHOLDER} argument where the file goes"
        )));
    } // End of if has_placeholder.

    Ok(SignCommand {
        program: program.clone(),
        args: args.to_vec(),
    })
} // End of fn parse_sign_command.

/// Splits a command line at spaces and tabs; double quotes group words and are removed.
/// No other escapes. An unbalanced quote is an error.
fn split_command_line(text: &str) -> Result<Vec<String>, XtaskError> {
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_word = false;

    for character in text.chars() {
        let is_quote = character == '"';
        let is_separator = !in_quotes && (character == ' ' || character == '\t');

        if is_quote {
            in_quotes = !in_quotes;
            has_word = true;
        } else if is_separator {
            if has_word {
                words.push(std::mem::take(&mut current));
            } // End of if has_word.
            has_word = false;
        } else {
            current.push(character);
            has_word = true;
        } // End of if is_quote.
    } // End of for character.

    if in_quotes {
        return Err(XtaskError::Usage(format!(
            "{SIGN_COMMAND_VARIABLE} has an unbalanced double quote"
        )));
    } // End of if in_quotes.

    if has_word {
        words.push(current);
    } // End of if has_word.

    Ok(words)
} // End of fn split_command_line.

/// A JSON object with one key.
fn object(key: &str, value: Value) -> Value {
    let mut map = serde_json::Map::new();

    map.insert(key.to_owned(), value);
    Value::Object(map)
} // End of fn object.

/// `arg` with [`FILE_PLACEHOLDER`] replaced by `file`.
fn replace_placeholder(arg: &str, file: &str) -> String {
    arg.replace(FILE_PLACEHOLDER, file)
} // End of fn replace_placeholder.

/// Names every missing tool at once, before anything builds.
fn check_tools(is_signing: bool) -> Result<(), XtaskError> {
    let missing: Vec<&str> = required_tools(is_signing)
        .iter()
        .filter(|tool| !is_tool_present(tool))
        .map(|tool| tool.name)
        .collect();
    let is_complete = missing.is_empty();

    if is_complete {
        return Ok(());
    } // End of if is_complete.

    Err(XtaskError::Limitation {
        what: "cargo xtask release cannot run here".to_owned(),
        why: format!("missing tools: {}", missing.join(", ")),
        how: "Install them as docs/RELEASE.md describes and run again (xtask installs nothing)"
            .to_owned(),
    })
} // End of fn check_tools.

/// The tools every release needs, plus signtool when signing.
fn required_tools(is_signing: bool) -> Vec<Tool> {
    let cargo: String = run::cargo();
    let mut tools: Vec<Tool> = vec![
        Tool {
            name: "node (Node.js)",
            program: "node".to_owned(),
            probe: vec!["--version"],
            must_succeed: true,
        },
        Tool {
            name: "npm",
            program: npm_program().to_owned(),
            probe: vec!["--version"],
            must_succeed: true,
        },
        Tool {
            name: "cargo-about",
            program: cargo.clone(),
            probe: vec!["about", "--version"],
            must_succeed: true,
        },
        Tool {
            name: "cargo-cyclonedx",
            program: cargo,
            probe: vec!["cyclonedx", "--version"],
            must_succeed: true,
        },
        Tool {
            name: "tar.exe (Windows)",
            program: system_tool("tar.exe"),
            probe: vec!["--version"],
            must_succeed: true,
        },
        Tool {
            name: "certutil.exe (Windows)",
            program: system_tool("certutil.exe"),
            probe: vec!["-?"],
            must_succeed: false,
        },
    ];

    if is_signing {
        tools.push(Tool {
            name: "signtool.exe (Windows SDK; or set CANDOR_SIGNTOOL)",
            program: signtool_program(),
            probe: vec!["/?"],
            must_succeed: false,
        });
    } // End of if is_signing.

    tools
} // End of fn required_tools.

/// True when the tool starts (and exits with success when it must).
fn is_tool_present(tool: &Tool) -> bool {
    let status = Command::new(&tool.program)
        .args(&tool.probe)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match status {
        Ok(status) => status.success() || !tool.must_succeed,
        Err(_) => false,
    } // End of match status.
} // End of fn is_tool_present.

/// `npm.cmd` on Windows (a batch file: `Command` does not add `.cmd` by itself).
fn npm_program() -> &'static str {
    if cfg!(windows) { "npm.cmd" } else { "npm" }
} // End of fn npm_program.

/// A tool in `%SystemRoot%\System32`, so a Unix-style `tar` earlier on the PATH (Git Bash)
/// is never picked; the bare name when `SystemRoot` is not set.
fn system_tool(name: &str) -> String {
    let system_root: Option<String> =
        std::env::var_os("SystemRoot").and_then(|root| root.into_string().ok());

    match system_root {
        Some(root) => format!("{root}\\System32\\{name}"),
        None => name.to_owned(),
    } // End of match system_root.
} // End of fn system_tool.

/// `CANDOR_SIGNTOOL` when set, else `signtool` from the PATH.
fn signtool_program() -> String {
    std::env::var(SIGNTOOL_VARIABLE)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "signtool".to_owned())
} // End of fn signtool_program.

/// The target folder and the workspace packages, from `cargo metadata`.
fn workspace_metadata() -> Result<Workspace, XtaskError> {
    let text: String = run::capture(
        &run::cargo(),
        &["metadata", "--format-version", "1", "--no-deps", "--locked"],
    )?;
    let metadata: Value =
        serde_json::from_str(&text).map_err(|failure| XtaskError::Metadata(failure.to_string()))?;

    parse_workspace(&metadata)
} // End of fn workspace_metadata.

/// Reads `target_directory` and each package's name and folder.
fn parse_workspace(metadata: &Value) -> Result<Workspace, XtaskError> {
    let target_dir: PathBuf = PathBuf::from(text_field(metadata, "target_directory")?);
    let packages_value: &Vec<Value> = metadata
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| XtaskError::Metadata("no packages array".to_owned()))?;
    let mut packages: Vec<(String, PathBuf)> = Vec::with_capacity(packages_value.len());

    for package in packages_value {
        let name: &str = text_field(package, "name")?;
        let manifest: &Path = Path::new(text_field(package, "manifest_path")?);
        let folder: &Path = manifest
            .parent()
            .ok_or_else(|| XtaskError::Metadata(format!("{name} has no package folder")))?;

        packages.push((name.to_owned(), folder.to_path_buf()));
    } // End of for package.

    Ok(Workspace {
        target_dir,
        packages,
    })
} // End of fn parse_workspace.

/// A string field of a JSON object.
fn text_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, XtaskError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| XtaskError::Metadata(format!("missing string field {field:?}")))
} // End of fn text_field.

/// `<target dir>\candor-release-<version>`.
fn default_out_dir(target_dir: &Path) -> PathBuf {
    target_dir.join(format!("candor-release-{VERSION}"))
} // End of fn default_out_dir.

/// Creates the output folder; refuses one that already holds files, so nothing from an
/// earlier run is mixed in (and nothing is deleted).
fn prepare_out_dir(out: &Path) -> Result<(), XtaskError> {
    let is_existing = out.exists();

    if is_existing {
        let mut entries = std::fs::read_dir(out).map_err(|source| io_error(out, source))?;
        let has_entries = entries.next().is_some();

        if has_entries {
            return Err(XtaskError::Usage(format!(
                "the output folder {} is not empty; give a new or empty folder with --out",
                out.display()
            )));
        } // End of if has_entries.
    } // End of if is_existing.

    std::fs::create_dir_all(out).map_err(|source| io_error(out, source))
} // End of fn prepare_out_dir.

/// `npm ci`, `npm run build` and `npm run check:dist` (no external URL in the built files).
fn build_frontend() -> Result<(), XtaskError> {
    let steps: [(&str, &[&str]); 3] = [
        ("frontend: npm ci", &["ci"]),
        ("frontend: npm run build", &["run", "build"]),
        ("frontend: npm run check:dist", &["run", "check:dist"]),
    ];

    for (name, npm_args) in steps {
        let step: Step = npm_step(name, npm_args);

        run::run_step(&step)?;
    } // End of for name.

    Ok(())
} // End of fn build_frontend.

/// An npm step with `--prefix crates/candor-gui/frontend`.
fn npm_step(name: &str, npm_args: &[&str]) -> Step {
    let mut args: Vec<String> = vec!["--prefix".to_owned(), FRONTEND_DIR.to_owned()];

    args.extend(npm_args.iter().map(|arg| (*arg).to_owned()));
    Step {
        name: name.to_owned(),
        program: npm_program().to_owned(),
        args,
        envs: Vec::new(),
    }
} // End of fn npm_step.

/// `tauri build --bundles nsis -- --locked` from `crates/candor-gui`, with the signing
/// command as a `--config` override when signing.
fn build_gui(signer: Option<&SignCommand>) -> Result<(), XtaskError> {
    let root: PathBuf = run::workspace_root();
    let script: PathBuf = root.join(TAURI_CLI_SCRIPT);
    let has_cli = script.is_file();

    if !has_cli {
        return Err(XtaskError::Limitation {
            what: "tauri build".to_owned(),
            why: format!("{} is missing after npm ci", script.display()),
            how: "add @tauri-apps/cli to the frontend's devDependencies".to_owned(),
        });
    } // End of if has_cli.

    let step: Step = Step {
        name: "tauri build (NSIS installer)".to_owned(),
        program: "node".to_owned(),
        args: tauri_build_args(&path_text(&script)?, signer),
        envs: Vec::new(),
    };

    run_step_in(&step, &root.join(GUI_DIR))
} // End of fn build_gui.

/// The arguments of `node tauri.js build ...`.
fn tauri_build_args(script: &str, signer: Option<&SignCommand>) -> Vec<String> {
    let mut args: Vec<String> = vec![
        script.to_owned(),
        "build".to_owned(),
        "--bundles".to_owned(),
        "nsis".to_owned(),
    ];

    if let Some(signer) = signer {
        args.push("--config".to_owned());
        args.push(signer.tauri_config());
    } // End of if let signer.

    args.push("--".to_owned());
    args.push("--locked".to_owned());
    args
} // End of fn tauri_build_args.

/// `cargo build --release --locked -p candor-cli -p candor-elevated`.
fn build_cli_and_helper() -> Result<(), XtaskError> {
    let step: Step = Step::cargo(
        "cargo build --release (candor-cli, candor-elevated)",
        &[
            "build",
            "--release",
            "--locked",
            "-p",
            "candor-cli",
            "-p",
            "candor-elevated",
        ],
    );

    run::run_step(&step)
} // End of fn build_cli_and_helper.

/// The three executables in the cargo release folder.
fn release_executables(release_dir: &Path) -> Vec<PathBuf> {
    PORTABLE_EXECUTABLES
        .iter()
        .map(|name| release_dir.join(name))
        .collect()
} // End of fn release_executables.

/// Where Tauri writes the NSIS installer.
fn installer_path(release_dir: &Path) -> PathBuf {
    release_dir
        .join("bundle")
        .join("nsis")
        .join(installer_name(VERSION, std::env::consts::ARCH))
} // End of fn installer_path.

/// Tauri's installer name: `<productName>_<version>_<arch>-setup.exe`.
fn installer_name(version: &str, rust_arch: &str) -> String {
    let arch: &str = match rust_arch {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }; // End of match rust_arch.

    format!("{PRODUCT_NAME}_{version}_{arch}-setup.exe")
} // End of fn installer_name.

/// Fails naming every expected build output that is missing.
fn require_files(executables: &[PathBuf], installer: &Path) -> Result<(), XtaskError> {
    let violations: Vec<String> = executables
        .iter()
        .map(PathBuf::as_path)
        .chain(std::iter::once(installer))
        .filter(|path| !path.is_file())
        .map(|path| format!("missing build output {}", path.display()))
        .collect();
    let is_complete = violations.is_empty();

    if is_complete {
        return Ok(());
    } // End of if is_complete.

    Err(XtaskError::Check {
        check: "release outputs",
        violations,
    })
} // End of fn require_files.

/// Signs `candor.exe` and `candor-elevated.exe` (Tauri signed the GUI and the installer),
/// then runs `signtool verify /pa` on all four. Does nothing without a signing command.
fn sign_and_verify(
    signer: Option<&SignCommand>,
    release_dir: &Path,
    installer: &Path,
) -> Result<(), XtaskError> {
    let Some(signer) = signer else {
        println!("==> signing skipped: {SIGN_COMMAND_VARIABLE} is not set (unsigned build)");
        return Ok(());
    }; // End of let-else signer.

    for name in [CLI_EXE, ELEVATED_EXE] {
        let file: String = path_text(&release_dir.join(name))?;
        let step: Step = Step {
            name: format!("sign {name}"),
            program: signer.program.clone(),
            args: signer.args_for(&file),
            envs: Vec::new(),
        };

        run::run_step(&step)?;
    } // End of for name.

    let mut signed: Vec<PathBuf> = release_executables(release_dir);

    signed.push(installer.to_path_buf());
    for file in &signed {
        let step: Step = Step {
            name: format!("signtool verify /pa {}", file.display()),
            program: signtool_program(),
            args: vec!["verify".to_owned(), "/pa".to_owned(), path_text(file)?],
            envs: Vec::new(),
        };

        run::run_step(&step)?;
    } // End of for file.

    Ok(())
} // End of fn sign_and_verify.

/// Copies the installer, writes the license report, the portable zip and the SBOMs into
/// `out`, and returns every published file.
fn assemble(
    workspace: &Workspace,
    release_dir: &Path,
    installer: &Path,
    out: &Path,
) -> Result<Vec<PathBuf>, XtaskError> {
    let installer_copy: PathBuf = out.join(file_name_of(installer)?);

    copy_file(installer, &installer_copy)?;

    let report: PathBuf = write_license_report(out)?;
    let zip: PathBuf = write_portable_zip(release_dir, &report, out)?;
    let mut published: Vec<PathBuf> = vec![installer_copy, zip, report];

    published.extend(write_sboms(&workspace.packages, out)?);
    Ok(published)
} // End of fn assemble.

/// `cargo fetch --locked` (cargo-about reads every locked crate's manifest), then
/// `cargo about generate --frozen` (offline: license files come from the crates on disk).
fn write_license_report(out: &Path) -> Result<PathBuf, XtaskError> {
    let report: PathBuf = out.join(LICENSE_REPORT);
    let report_text: String = path_text(&report)?;
    let fetch: Step = Step::cargo("cargo fetch --locked", &["fetch", "--locked"]);
    let about: Step = Step::cargo(
        "license report (cargo about)",
        &[
            "about",
            "generate",
            "--frozen",
            "--fail",
            "--workspace",
            "-c",
            "about.toml",
            "-o",
            report_text.as_str(),
            "about.hbs",
        ],
    );

    run::run_step(&fetch)?;
    run::run_step(&about)?;
    Ok(report)
} // End of fn write_license_report.

/// The portable folder's entries, relative to it, in the order they are written.
fn portable_entries() -> Vec<String> {
    let mut entries: Vec<String> = PORTABLE_EXECUTABLES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();

    entries.push(PORTABLE_MARKER.to_owned());
    entries.push(format!("{LICENSES_DIR}/{LICENSE_REPORT}"));
    entries
} // End of fn portable_entries.

/// Fails naming every portable entry missing from `folder` before it is zipped.
fn require_portable_entries(folder: &Path) -> Result<(), XtaskError> {
    let violations: Vec<String> = portable_entries()
        .iter()
        .filter(|entry| !folder.join(entry.as_str()).is_file())
        .map(|entry| format!("the portable folder has no {entry}"))
        .collect();
    let is_complete = violations.is_empty();

    if is_complete {
        return Ok(());
    } // End of if is_complete.

    Err(XtaskError::Check {
        check: "portable zip",
        violations,
    })
} // End of fn require_portable_entries.

/// The portable folder name, also the zip's top folder.
fn portable_folder_name() -> String {
    format!("{PRODUCT_NAME}-{VERSION}-portable")
} // End of fn portable_folder_name.

/// Builds `<out>\Candor-<version>-portable\` and zips it with `tar.exe -a`.
fn write_portable_zip(
    release_dir: &Path,
    report: &Path,
    out: &Path,
) -> Result<PathBuf, XtaskError> {
    let folder_name: String = portable_folder_name();
    let folder: PathBuf = out.join(&folder_name);
    let licenses: PathBuf = folder.join(LICENSES_DIR);
    let zip: PathBuf = out.join(format!("{folder_name}.zip"));

    std::fs::create_dir_all(&licenses).map_err(|source| io_error(&licenses, source))?;
    for name in PORTABLE_EXECUTABLES {
        copy_file(&release_dir.join(name), &folder.join(name))?;
    } // End of for name.

    let marker: PathBuf = folder.join(PORTABLE_MARKER);

    std::fs::write(&marker, MARKER_TEXT).map_err(|source| io_error(&marker, source))?;
    copy_file(report, &licenses.join(LICENSE_REPORT))?;
    require_portable_entries(&folder)?;

    let step: Step = Step {
        name: "portable zip (tar.exe -a)".to_owned(),
        program: system_tool("tar.exe"),
        args: zip_args(&path_text(&zip)?, &path_text(out)?, &folder_name),
        envs: Vec::new(),
    };

    run::run_step(&step)?;
    Ok(zip)
} // End of fn write_portable_zip.

/// `tar.exe -a -c -f <zip> -C <out> <folder>`: `-a` picks ZIP from the file name.
fn zip_args(zip: &str, out: &str, folder_name: &str) -> Vec<String> {
    vec![
        "-a".to_owned(),
        "-c".to_owned(),
        "-f".to_owned(),
        zip.to_owned(),
        "-C".to_owned(),
        out.to_owned(),
        folder_name.to_owned(),
    ]
} // End of fn zip_args.

/// Runs `cargo cyclonedx --format json` and moves each SBOM it created into `<out>\sbom`;
/// every shipped package must have one.
fn write_sboms(packages: &[(String, PathBuf)], out: &Path) -> Result<Vec<PathBuf>, XtaskError> {
    let folders: Vec<&Path> = packages
        .iter()
        .map(|(_, folder)| folder.as_path())
        .collect();
    let before: Vec<PathBuf> = sbom_files(&folders)?;
    let step: Step = Step::cargo("SBOM (cargo cyclonedx)", &["cyclonedx", "--format", "json"]);

    run::run_step(&step)?;

    let created: Vec<PathBuf> = sbom_files(&folders)?
        .into_iter()
        .filter(|path| !before.contains(path))
        .collect();

    require_shipped_sboms(packages, &created)?;

    let sbom_dir: PathBuf = out.join(SBOM_DIR);
    let mut moved: Vec<PathBuf> = Vec::with_capacity(created.len());

    std::fs::create_dir_all(&sbom_dir).map_err(|source| io_error(&sbom_dir, source))?;
    for file in &created {
        let target: PathBuf = sbom_dir.join(file_name_of(file)?);

        move_file(file, &target)?;
        moved.push(target);
    } // End of for file.

    Ok(moved)
} // End of fn write_sboms.

/// Every `*.cdx.json` directly in the given folders.
fn sbom_files(folders: &[&Path]) -> Result<Vec<PathBuf>, XtaskError> {
    let mut files: Vec<PathBuf> = Vec::new();

    for folder in folders {
        let entries = std::fs::read_dir(folder).map_err(|source| io_error(folder, source))?;

        for entry in entries {
            let path: PathBuf = entry.map_err(|source| io_error(folder, source))?.path();
            let is_sbom = is_sbom_file(&path);

            if is_sbom {
                files.push(path);
            } // End of if is_sbom.
        } // End of for entry.
    } // End of for folder.

    Ok(files)
} // End of fn sbom_files.

/// True for a file whose name ends in `.cdx.json`.
fn is_sbom_file(path: &Path) -> bool {
    let has_suffix = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(SBOM_SUFFIX));

    has_suffix && path.is_file()
} // End of fn is_sbom_file.

/// Fails naming each shipped package with no new SBOM in its folder.
fn require_shipped_sboms(
    packages: &[(String, PathBuf)],
    created: &[PathBuf],
) -> Result<(), XtaskError> {
    let violations: Vec<String> = SHIPPED_PACKAGES
        .iter()
        .filter(|name| !has_sbom_for(packages, created, name))
        .map(|name| format!("cargo cyclonedx wrote no SBOM for {name}"))
        .collect();
    let is_complete = violations.is_empty();

    if is_complete {
        return Ok(());
    } // End of if is_complete.

    Err(XtaskError::Check {
        check: "SBOM",
        violations,
    })
} // End of fn require_shipped_sboms.

/// True when one of `created` lies directly in the folder of the package `name`.
fn has_sbom_for(packages: &[(String, PathBuf)], created: &[PathBuf], name: &str) -> bool {
    let folder: Option<&Path> = packages
        .iter()
        .find(|(package, _)| package == name)
        .map(|(_, folder)| folder.as_path());

    folder.is_some_and(|folder| created.iter().any(|file| file.parent() == Some(folder)))
} // End of fn has_sbom_for.

/// Hashes every published file with `certutil` and writes `SHA256SUMS.txt`.
fn write_sums(out: &Path, published: &[PathBuf]) -> Result<(), XtaskError> {
    let mut lines: Vec<(String, String)> = Vec::with_capacity(published.len());

    for file in published {
        let hash: String = sha256_with_certutil(file)?;
        let name: String = relative_name(out, file)?;

        lines.push((hash, name));
    } // End of for file.

    lines.sort_by(|left, right| left.1.cmp(&right.1));

    let sums: PathBuf = out.join(SUMS_FILE);

    std::fs::write(&sums, format_sums(&lines)).map_err(|source| io_error(&sums, source))
} // End of fn write_sums.

/// `certutil -hashfile <file> SHA256`, parsed.
fn sha256_with_certutil(file: &Path) -> Result<String, XtaskError> {
    let file_text: String = path_text(file)?;
    let output: String = run::capture(
        &system_tool("certutil.exe"),
        &["-hashfile", file_text.as_str(), "SHA256"],
    )?;

    parse_certutil_hash(&output).ok_or_else(|| XtaskError::Check {
        check: "SHA-256",
        violations: vec![format!("certutil printed no SHA-256 for {file_text}")],
    })
} // End of fn sha256_with_certutil.

/// The hash in `certutil -hashfile` output: the one line that is 64 hexadecimal digits once
/// spaces are removed (older Windows prints them in pairs; the other lines are localized).
fn parse_certutil_hash(output: &str) -> Option<String> {
    output
        .lines()
        .map(|line| line.replace(' ', "").trim().to_ascii_lowercase())
        .find(|line| is_sha256_hex(line))
} // End of fn parse_certutil_hash.

/// True for exactly 64 hexadecimal digits.
fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|character| character.is_ascii_hexdigit())
} // End of fn is_sha256_hex.

/// The hash list in the `sha256sum` format (`<hash>  <name>`, LF line ends), which
/// `sha256sum -c` checks and a reader compares with `Get-FileHash`.
fn format_sums(lines: &[(String, String)]) -> String {
    lines
        .iter()
        .map(|(hash, name)| format!("{hash}  {name}\n"))
        .collect()
} // End of fn format_sums.

/// `file` relative to `out`, with `/` separators.
fn relative_name(out: &Path, file: &Path) -> Result<String, XtaskError> {
    let relative: &Path = file.strip_prefix(out).map_err(|_| XtaskError::Check {
        check: "SHA-256",
        violations: vec![format!("{} is outside {}", file.display(), out.display())],
    })?;
    let parts: Vec<&str> = relative
        .components()
        .map(|part| part.as_os_str().to_str())
        .collect::<Option<Vec<&str>>>()
        .ok_or_else(|| XtaskError::Usage(format!("{} is not Unicode", relative.display())))?;

    Ok(parts.join("/"))
} // End of fn relative_name.

/// Prints what was written, whether it is signed, and the checks left for the VM job.
fn print_summary(out: &Path, published: &[PathBuf], is_signed: bool) {
    let signing: &str = if is_signed {
        "signed and verified with signtool verify /pa"
    } else {
        "UNSIGNED (CANDOR_SIGN_COMMAND not set)"
    };

    println!("release written to {} ({signing}):", out.display());
    for file in published {
        println!("  {}", file.display());
    } // End of for file.
    println!("  {}", out.join(SUMS_FILE).display());
    println!("not run here (release VM job):");
    for check in VM_ONLY_CHECKS {
        println!("  - {check}");
    } // End of for check.
} // End of fn print_summary.

/// Runs a step with inherited output from `cwd`, failing on a non-zero exit.
fn run_step_in(step: &Step, cwd: &Path) -> Result<(), XtaskError> {
    println!("==> {}", step.name);

    let status = Command::new(&step.program)
        .args(&step.args)
        .envs(step.envs.iter().map(|(name, value)| (name, value)))
        .current_dir(cwd)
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
} // End of fn run_step_in.

/// The path as text for a command argument; a non-Unicode path is refused rather than
/// converted lossily.
fn path_text(path: &Path) -> Result<String, XtaskError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| XtaskError::Usage(format!("{} is not Unicode", path.display())))
} // End of fn path_text.

/// The file name of `path`.
fn file_name_of(path: &Path) -> Result<&std::ffi::OsStr, XtaskError> {
    path.file_name()
        .ok_or_else(|| XtaskError::Usage(format!("{} has no file name", path.display())))
} // End of fn file_name_of.

/// Copies one file.
fn copy_file(from: &Path, to: &Path) -> Result<(), XtaskError> {
    std::fs::copy(from, to)
        .map(|_| ())
        .map_err(|source| io_error(from, source))
} // End of fn copy_file.

/// Moves a file the release just created (rename, or copy then remove across volumes).
fn move_file(from: &Path, to: &Path) -> Result<(), XtaskError> {
    // A failed rename (another volume) is not an error here: the copy below reports its own.
    let is_renamed = std::fs::rename(from, to).is_ok();

    if is_renamed {
        return Ok(());
    } // End of if is_renamed.

    copy_file(from, to)?;
    std::fs::remove_file(from).map_err(|source| io_error(from, source))
} // End of fn move_file.

/// An I/O error on `path`.
fn io_error(path: &Path, source: std::io::Error) -> XtaskError {
    XtaskError::Io {
        path: path.to_path_buf(),
        source,
    }
} // End of fn io_error.

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    /// The quoted strings of the TOML array that starts on the line `<key> = [`.
    fn quoted_list(text: &str, key: &str) -> Vec<String> {
        let start: String = format!("{key} = [");
        let mut lines = text
            .lines()
            .skip_while(|line| !line.trim_start().starts_with(&start));
        let mut found: Vec<String> = Vec::new();

        for line in lines.by_ref() {
            let content: &str = line.split('#').next().unwrap();
            let pieces: Vec<&str> = content.split('"').collect();

            for (index, piece) in pieces.iter().enumerate() {
                if index % 2 == 1 {
                    found.push((*piece).to_owned());
                }
            }
            if content.contains(']') {
                break;
            }
        }
        found
    }

    /// A workspace file with LF line ends (a CRLF checkout reads the same).
    fn read_root(name: &str) -> String {
        std::fs::read_to_string(run::workspace_root().join(name))
            .unwrap()
            .replace('\r', "")
    }

    #[test]
    fn options_accept_nothing_or_out_folder_only() {
        let default = parse_options(&[]).unwrap();
        let out = parse_options(&strings(&["--out", r"D:\release"])).unwrap();

        assert_eq!(default, ReleaseOptions { out: None });
        assert_eq!(out.out, Some(PathBuf::from(r"D:\release")));
        for bad in [
            strings(&["--out"]),
            strings(&["--out", " "]),
            strings(&["--folder", "x"]),
            strings(&["--out", "x", "extra"]),
            strings(&["release"]),
        ] {
            let error = parse_options(&bad).unwrap_err();
            assert!(matches!(error, XtaskError::Usage(_)), "{bad:?}");
        }
    }

    #[test]
    fn default_out_dir_is_versioned_under_target() {
        let out = default_out_dir(Path::new(r"D:\target"));

        assert_eq!(
            out,
            Path::new(r"D:\target").join(format!("candor-release-{VERSION}"))
        );
    }

    #[test]
    fn portable_zip_holds_three_executables_marker_and_licenses() {
        assert_eq!(
            portable_entries(),
            strings(&[
                "candor.exe",
                "candor-gui.exe",
                "candor-elevated.exe",
                "portable.marker",
                "licenses/THIRD-PARTY-LICENSES.html",
            ])
        );
        assert_eq!(portable_folder_name(), format!("Candor-{VERSION}-portable"));
    }

    /// A fresh folder under `CANDOR_TEST_ROOT` (never on the system drive), removed by the
    /// caller.
    fn test_folder(name: &str) -> PathBuf {
        let root = PathBuf::from(std::env::var_os("CANDOR_TEST_ROOT").expect("CANDOR_TEST_ROOT"));
        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let root_text = root.to_string_lossy().to_ascii_uppercase();

        assert!(!root_text.starts_with(&system_drive.to_ascii_uppercase()));
        let folder = root.join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn portable_folder_is_checked_entry_by_entry_before_zipping() {
        let folder = test_folder("xtask-release-portable");
        std::fs::create_dir_all(folder.join(LICENSES_DIR)).unwrap();
        for entry in portable_entries() {
            std::fs::write(folder.join(&entry), b"x").unwrap();
        }

        let complete = require_portable_entries(&folder);
        std::fs::remove_file(folder.join(PORTABLE_MARKER)).unwrap();
        let without_marker = require_portable_entries(&folder);
        std::fs::remove_dir_all(&folder).unwrap();

        assert!(complete.is_ok());
        let error = without_marker.unwrap_err();
        assert!(
            matches!(error, XtaskError::Check { ref violations, .. } if violations.len() == 1 && violations[0].contains(PORTABLE_MARKER)),
            "{error:?}"
        );
    }

    #[test]
    fn a_non_empty_output_folder_is_refused_and_nothing_is_deleted() {
        let folder = test_folder("xtask-release-out");
        let fresh = folder.join("fresh");
        let earlier = folder.join("earlier");
        std::fs::create_dir_all(&earlier).unwrap();
        std::fs::write(earlier.join("old.zip"), b"old").unwrap();

        let fresh_result = prepare_out_dir(&fresh);
        let earlier_result = prepare_out_dir(&earlier);
        let old_kept = earlier.join("old.zip").is_file();
        let fresh_made = fresh.is_dir();
        std::fs::remove_dir_all(&folder).unwrap();

        assert!(fresh_result.is_ok() && fresh_made);
        assert!(matches!(earlier_result, Err(XtaskError::Usage(_))));
        assert!(old_kept);
    }

    #[test]
    fn portable_marker_name_matches_the_core_constant() {
        let source = read_root("crates/candor-core/src/data_location.rs");

        assert!(source.contains(&format!(
            "pub const PORTABLE_MARKER: &str = \"{PORTABLE_MARKER}\";"
        )));
    }

    #[test]
    fn zip_arguments_put_the_folder_at_the_zip_root() {
        let args = zip_args(r"D:\out\Candor.zip", r"D:\out", "Candor-0.1.0-portable");

        assert_eq!(
            args,
            strings(&[
                "-a",
                "-c",
                "-f",
                r"D:\out\Candor.zip",
                "-C",
                r"D:\out",
                "Candor-0.1.0-portable"
            ])
        );
    }

    #[test]
    fn system_tools_come_from_system32() {
        let tar = system_tool("tar.exe");

        if std::env::var_os("SystemRoot").is_some() {
            assert!(tar.ends_with(r"\System32\tar.exe"), "{tar}");
        } else {
            assert_eq!(tar, "tar.exe");
        }
    }

    #[test]
    fn sums_use_the_sha256sum_format_sorted_by_name() {
        let hash_a = "a".repeat(64);
        let hash_b = "0123456789abcdef".repeat(4);
        let lines = vec![
            (hash_a.clone(), "Candor_0.1.0_x64-setup.exe".to_owned()),
            (hash_b.clone(), "sbom/candor-cli.cdx.json".to_owned()),
        ];

        let text = format_sums(&lines);

        assert_eq!(
            text,
            format!("{hash_a}  Candor_0.1.0_x64-setup.exe\n{hash_b}  sbom/candor-cli.cdx.json\n")
        );
        for line in text.lines() {
            let (hash, name) = line.split_once("  ").unwrap();
            assert!(is_sha256_hex(hash));
            assert!(!name.contains('\\'));
        }
    }

    #[test]
    fn relative_names_use_forward_slashes_and_refuse_outside_files() {
        let out = Path::new(r"D:\out");

        assert_eq!(
            relative_name(out, &out.join("sbom").join("candor-gui.cdx.json")).unwrap(),
            "sbom/candor-gui.cdx.json"
        );
        assert!(relative_name(out, Path::new(r"D:\elsewhere\x.zip")).is_err());
    }

    #[test]
    fn certutil_hash_is_found_in_any_language_and_old_format() {
        let hex = "0123456789abcdef".repeat(4);
        let english = format!(
            "SHA256 hash of D:\\out\\x.zip:\r\n{hex}\r\nCertUtil: -hashfile command completed successfully.\r\n"
        );
        let portuguese = format!(
            "SHA256 hash de D:\\out\\x.zip:\r\n{}\r\nCertUtil: -hashfile comando concluído com êxito.\r\n",
            hex.to_ascii_uppercase()
        );
        let spaced: String = hex
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect::<Vec<&str>>()
            .join(" ");
        let old = format!("SHA256 hash of file x.zip:\r\n{spaced}\r\nCertUtil: done.\r\n");

        assert_eq!(parse_certutil_hash(&english), Some(hex.clone()));
        assert_eq!(parse_certutil_hash(&portuguese), Some(hex.clone()));
        assert_eq!(parse_certutil_hash(&old), Some(hex));
        assert_eq!(parse_certutil_hash("CertUtil: error 0x80070002\r\n"), None);
        assert_eq!(parse_certutil_hash(&"a".repeat(63)), None);
    }

    #[test]
    fn sign_command_splits_quotes_and_needs_the_file_placeholder() {
        let signer = parse_sign_command(
            r#""C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe" sign /fd SHA256 /n "Candor Dev" %1"#,
        )
        .unwrap();

        assert_eq!(
            signer.program,
            r"C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe"
        );
        assert_eq!(
            signer.args_for(r"D:\t\candor.exe"),
            strings(&[
                "sign",
                "/fd",
                "SHA256",
                "/n",
                "Candor Dev",
                r"D:\t\candor.exe"
            ])
        );
        assert!(parse_sign_command("signtool sign /fd SHA256").is_err());
        assert!(parse_sign_command(r#"signtool "sign %1"#).is_err());
        assert!(parse_sign_command("   ").is_err());
    }

    #[test]
    fn tauri_signing_override_keeps_the_placeholder_for_tauri() {
        let signer = parse_sign_command("signtool sign /fd SHA256 %1").unwrap();
        let config: Value = serde_json::from_str(&signer.tauri_config()).unwrap();
        let sign = &config["bundle"]["windows"]["signCommand"];

        assert_eq!(sign["cmd"], "signtool");
        assert_eq!(
            sign["args"],
            serde_json::json!(["sign", "/fd", "SHA256", "%1"])
        );
    }

    #[test]
    fn tauri_build_is_nsis_only_locked_and_signs_only_with_a_command() {
        let signer = parse_sign_command("signtool sign %1").unwrap();
        let unsigned = tauri_build_args("tauri.js", None);
        let signed = tauri_build_args("tauri.js", Some(&signer));

        assert_eq!(
            unsigned,
            strings(&["tauri.js", "build", "--bundles", "nsis", "--", "--locked"])
        );
        assert_eq!(signed.len(), unsigned.len() + 2);
        assert_eq!(signed[4], "--config");
        assert!(!unsigned.iter().any(|arg| arg.contains("signCommand")));
    }

    #[test]
    fn installer_name_follows_tauri() {
        assert_eq!(
            installer_name("0.1.0", "x86_64"),
            "Candor_0.1.0_x64-setup.exe"
        );
        assert_eq!(
            installer_name("0.1.0", "aarch64"),
            "Candor_0.1.0_arm64-setup.exe"
        );
    }

    #[test]
    fn signtool_is_required_only_when_signing() {
        let unsigned: Vec<&str> = required_tools(false).iter().map(|tool| tool.name).collect();
        let signed: Vec<&str> = required_tools(true).iter().map(|tool| tool.name).collect();

        assert!(!unsigned.iter().any(|name| name.starts_with("signtool")));
        assert!(signed.iter().any(|name| name.starts_with("signtool")));
        assert!(unsigned.contains(&"cargo-about") && unsigned.contains(&"cargo-cyclonedx"));
    }

    #[test]
    fn workspace_metadata_is_parsed_and_malformed_metadata_refused() {
        let metadata = serde_json::json!({
            "target_directory": r"D:\target",
            "packages": [
                {"name": "candor-gui", "manifest_path": r"D:\w\crates\candor-gui\Cargo.toml"}
            ]
        });
        let workspace = parse_workspace(&metadata).unwrap();

        assert_eq!(workspace.target_dir, PathBuf::from(r"D:\target"));
        assert_eq!(
            workspace.packages,
            vec![(
                "candor-gui".to_owned(),
                PathBuf::from(r"D:\w\crates\candor-gui")
            )]
        );
        assert!(parse_workspace(&serde_json::json!({"packages": []})).is_err());
    }

    #[test]
    fn every_shipped_package_needs_its_own_sbom() {
        let packages = vec![
            ("candor-cli".to_owned(), PathBuf::from(r"D:\w\cli")),
            ("candor-gui".to_owned(), PathBuf::from(r"D:\w\gui")),
            (
                "candor-elevated".to_owned(),
                PathBuf::from(r"D:\w\elevated"),
            ),
        ];
        let all = vec![
            PathBuf::from(r"D:\w\cli\candor-cli.cdx.json"),
            PathBuf::from(r"D:\w\gui\candor-gui.cdx.json"),
            PathBuf::from(r"D:\w\elevated\candor-elevated.cdx.json"),
        ];
        let missing_gui = vec![all[0].clone(), all[2].clone()];

        assert!(require_shipped_sboms(&packages, &all).is_ok());
        let error = require_shipped_sboms(&packages, &missing_gui).unwrap_err();
        assert!(
            matches!(error, XtaskError::Check { ref violations, .. } if violations.len() == 1 && violations[0].contains("candor-gui"))
        );
    }

    #[test]
    fn about_toml_accepts_exactly_the_licenses_deny_toml_allows() {
        let deny = read_root("deny.toml");
        let about = read_root("about.toml");
        let mut allowed = quoted_list(&deny, "allow");
        let mut accepted = quoted_list(&about, "accepted");

        assert!(!allowed.is_empty());
        allowed.sort();
        accepted.sort();
        assert_eq!(accepted, allowed);
    }

    #[test]
    fn every_deny_license_exception_has_an_about_section() {
        let deny = read_root("deny.toml");
        let about = read_root("about.toml");
        let exception_crates: Vec<&str> = deny
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("{ crate = \""))
            .filter(|rest| rest.contains("allow = ["))
            .filter_map(|rest| rest.split('"').next())
            .collect();

        assert!(!exception_crates.is_empty());
        for name in exception_crates {
            assert!(
                about.contains(&format!("\n[{name}]\naccepted = [")),
                "{name}"
            );
        }
    }

    #[test]
    fn license_template_loads_nothing_from_the_network() {
        let template = read_root("about.hbs").to_ascii_lowercase();

        assert!(!template.contains("http://") && !template.contains("https://"));
        assert!(!template.contains("<script") && !template.contains("src="));
        assert!(!template.contains("{{{"), "every value is HTML-escaped");
    }
}
