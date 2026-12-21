//! `cargo xtask release [--out DIR]`: the release job's steps (PLAN.md "Distribution, signing
//! and security software"), on Windows, in this order:
//!
//! 1. `npm ci`, `npm run build` and `npm run check:dist` in `crates/candor-gui/frontend`.
//! 2. `cargo build --release --locked -p candor-cli -p candor-elevated`.
//! 3. Signing of `candor.exe` and `candor-elevated.exe`, only when `CANDOR_SIGN_COMMAND` is set.
//! 4. `<out>\licenses\`: `LICENSE-MIT` and `LICENSE-APACHE` from the workspace root, one
//!    `cargo about generate --frozen` report per shipped package (after `cargo fetch --locked`)
//!    and the license files of the frontend's production npm packages.
//! 5. The sidecars copied to `crates/candor-gui/binaries/<name>-<target triple>.exe` and the
//!    license files to `crates/candor-gui/licenses/` (both gitignored), then
//!    `tauri build --bundles nsis --config <json> -- --locked` in `crates/candor-gui`: the
//!    `--config` JSON adds `bundle.externalBin` and `bundle.resources`, so the current-user NSIS
//!    installer puts `candor.exe`, `candor-elevated.exe` and `licenses\` beside
//!    `candor-gui.exe`, and, when signing, the `signCommand` with which Tauri signs
//!    `candor-gui.exe` and the installer (never written to a file). The generated
//!    `installer.nsi` must install every one of them.
//! 6. `signtool verify /pa` on the three executables and the installer (when signing).
//! 7. The portable folder (three executables, `licenses\`, `portable.marker`), assembled in
//!    `<target dir>\candor-portable-staging\` (not in the output folder), its file times set to
//!    `SOURCE_DATE_EPOCH` or the HEAD commit time, zipped with the Windows `tar.exe`.
//! 8. The SBOMs: `cargo cyclonedx` for the shipped packages only (the others' are deleted) and
//!    `npm sbom` of the frontend, kept to its production packages.
//! 9. `toolchain.txt`: what built the release, each tool as it reports itself (`rustc -vV`,
//!    `cargo -V`, the `link.exe` and `rc.exe` banners, the Windows SDK versions, `node` and
//!    `npm`, `@tauri-apps/cli` and the cargo tools); a tool that cannot be read is recorded as
//!    such, never guessed.
//! 10. `SHA256SUMS.txt` over every published file, computed with `certutil -hashfile`.
//!
//! Every cargo build runs with `--remap-path-prefix` for cargo's home, the workspace and the
//! target folder (added to the flags already set), so no path of the build PC is embedded.
//!
//! Missing tools are named before anything builds; nothing is installed. The output folder
//! must be new or empty. Installing, uninstalling and verifying on a clean machine belong to
//! the release VM job (listed at the end of the run), never to a developer's PC.

use std::ffi::OsString;
use std::fs::FileTimes;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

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

/// The folder under the cargo target dir in which the portable folder is assembled (emptied on
/// every release), so the output folder holds only published files.
const PORTABLE_STAGING_DIR: &str = "candor-portable-staging";

/// The marker's content: a note for whoever opens it.
const MARKER_TEXT: &str = "Candor portable mode: with this file beside the executables, \
settings, logs and history are kept in the data folder here instead of %LOCALAPPDATA%\\Candor.\r\n";

/// The licenses folder: in the output folder, the portable folder, the installed folder, and
/// (gitignored, staged for `tauri build`) in `crates/candor-gui`.
const LICENSES_DIR: &str = "licenses";

/// Candor's own license files at the workspace root (`license = "MIT OR Apache-2.0"`).
const OWN_LICENSES: [&str; 2] = ["LICENSE-MIT", "LICENSE-APACHE"];

/// The license report of the frontend's production npm packages.
const NPM_LICENSE_REPORT: &str = "THIRD-PARTY-LICENSES-frontend.txt";

/// The frontend's lock file, relative to the frontend folder.
const NPM_LOCK_FILE: &str = "package-lock.json";

/// How a license file name starts (upper case), in an npm package folder.
const NPM_LICENSE_PREFIXES: [&str; 4] = ["LICENSE", "LICENCE", "COPYING", "NOTICE"];

/// The SBOM folder inside the output folder.
const SBOM_DIR: &str = "sbom";

/// The file name ending of a CycloneDX JSON SBOM.
const SBOM_SUFFIX: &str = ".cdx.json";

/// The CycloneDX SBOM of the frontend's production npm packages.
const NPM_SBOM: &str = "candor-gui-frontend.cdx.json";

/// The executables the installer puts beside `candor-gui.exe` (Tauri `bundle.externalBin`).
const SIDECAR_EXECUTABLES: [&str; 2] = [CLI_EXE, ELEVATED_EXE];

/// The gitignored folder of `crates/candor-gui` that holds the staged sidecars.
const SIDECAR_DIR: &str = "binaries";

/// Makes Tauri leave the sidecars alone when signing: this task signed them before the bundle.
const SKIP_SIDECAR_SIGNING_VARIABLE: &str = "TAURI_SKIP_SIDECAR_SIGNATURE_CHECK";

/// The variable that fixes the portable files' times (whole seconds since 1970).
const SOURCE_DATE_EPOCH_VARIABLE: &str = "SOURCE_DATE_EPOCH";

/// Cargo's variable for rustc flags, separated by [`ENCODED_FLAG_SEPARATOR`].
const ENCODED_RUSTFLAGS_VARIABLE: &str = "CARGO_ENCODED_RUSTFLAGS";

/// The plain rustc flags variable (separated by whitespace).
const RUSTFLAGS_VARIABLE: &str = "RUSTFLAGS";

/// The separator of `CARGO_ENCODED_RUSTFLAGS` (ASCII unit separator, so paths keep spaces).
const ENCODED_FLAG_SEPARATOR: char = '\u{1f}';

/// What cargo's home folder (the registry sources) becomes in the built binaries.
const CARGO_HOME_REMAP: &str = "/cargo";

/// What the workspace folder becomes in the built binaries.
const WORKSPACE_REMAP: &str = "/candor";

/// What the target folder (build-script output) becomes in the built binaries.
const TARGET_REMAP: &str = "/target";

/// `FILE_WRITE_ATTRIBUTES`: the access right that lets a handle change file times.
#[cfg(windows)]
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;

/// `FILE_FLAG_BACKUP_SEMANTICS`: lets `CreateFileW` open a folder.
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// The hash list file name.
const SUMS_FILE: &str = "SHA256SUMS.txt";

/// The record of the tools that built the release, published beside it.
const TOOLCHAIN_FILE: &str = "toolchain.txt";

/// The manifest of the `@tauri-apps/cli` package `npm ci` installed (its `version` field).
const TAURI_CLI_PACKAGE: &str =
    "crates/candor-gui/frontend/node_modules/@tauri-apps/cli/package.json";

/// The cargo subcommands whose versions `toolchain.txt` records: the release's own two, then
/// the CI gates' (one that is not installed is recorded as such).
const RECORDED_CARGO_TOOLS: [&str; 4] = ["about", "cyclonedx", "nextest", "deny"];

/// vswhere.exe, relative to `%ProgramFiles(x86)%` (the Visual Studio installer puts it there).
const VSWHERE_RELATIVE: &str = r"Microsoft Visual Studio\Installer\vswhere.exe";

/// The Visual Studio component with the x64 MSVC tools, the one cargo's linker search needs.
const VC_TOOLS_COMPONENT: &str = "Microsoft.VisualStudio.Component.VC.Tools.x86.x64";

/// The variable a developer prompt sets to choose the MSVC tools version.
const VC_TOOLS_VERSION_VARIABLE: &str = "VCToolsVersion";

/// The file naming the default MSVC tools version, relative to the Visual Studio folder.
const VC_TOOLS_VERSION_FILE: &str = r"VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt";

/// The MSVC tools folder, relative to the Visual Studio folder.
const VC_TOOLS_DIR: &str = r"VC\Tools\MSVC";

/// The x64-hosted, x64-targeting linker, relative to one MSVC tools version folder.
const X64_LINKER_RELATIVE: &str = r"bin\Hostx64\x64\link.exe";

/// The registry key naming the Windows SDK root folders.
const KITS_ROOTS_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots";

/// The value of [`KITS_ROOTS_KEY`] naming the Windows 10 and later SDK root folder.
const KITS_ROOT_VALUE: &str = "KitsRoot10";

/// The registry type word `reg query` prints between a value's name and its text.
const REGISTRY_STRING_TYPE: &str = "REG_SZ";

/// The x64 resource compiler, relative to one `<SDK root>\bin\<version>` folder.
const SDK_X64_RC_RELATIVE: &str = r"x64\rc.exe";

/// The variable `embed-resource` reads, after `RC_<target>` and `RC_<target with _>`, for the
/// resource compiler to use.
const RC_VARIABLE: &str = "RC";

/// How `toolchain.txt` starts a line for a tool it could not read.
const UNAVAILABLE_PREFIX: &str = "not available: ";

/// The checks that need a clean machine and belong to the release VM job.
const VM_ONLY_CHECKS: [&str; 6] = [
    "silent install and uninstall of the NSIS installer (current user, no admin prompt)",
    "the installed folder holds candor-gui.exe, candor.exe, candor-elevated.exe and licenses\\, \
     and a schedule set in the GUI starts the installed candor.exe",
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

    /// Tauri's `bundle.windows.signCommand` value (the placeholder stays for Tauri to fill).
    fn tauri_value(&self) -> Value {
        let mut command = serde_json::Map::new();

        command.insert("cmd".to_owned(), Value::from(self.program.as_str()));
        command.insert("args".to_owned(), Value::from(self.args.clone()));
        Value::Object(command)
    } // End of fn tauri_value.
} // End of impl SignCommand.

/// One production package of the frontend, from `package-lock.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmPackage {
    /// The package name.
    name: String,
    /// Its version.
    version: String,
    /// Its declared license (`UNKNOWN` when the lock file names none).
    license: String,
    /// Its folder relative to the frontend folder (`node_modules/...`, `/` separators).
    folder: String,
    /// True for an optional dependency, which npm skips on other platforms.
    is_optional: bool,
} // End of struct NpmPackage.

/// The license files one npm package ships.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmLicenseSection {
    /// The package.
    package: NpmPackage,
    /// Each license file: name and text (LF line ends).
    files: Vec<(String, String)>,
} // End of struct NpmLicenseSection.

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

/// One section of `toolchain.txt`: what was asked and what the tool answered.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ToolchainEntry {
    /// The heading: the command run, or the tool and how it was found.
    heading: String,
    /// The tool's answer (LF line ends), or why it could not be read.
    text: String,
} // End of struct ToolchainEntry.

/// What a program printed when started for `toolchain.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeOutput {
    /// True when it exited with success.
    is_success: bool,
    /// Its standard output, then its standard error (lossy UTF-8, LF line ends, trimmed).
    text: String,
} // End of struct ProbeOutput.

/// The x64 linker of the latest Visual Studio that has the MSVC x64 tools.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MsvcLinker {
    /// The MSVC tools version used, e.g. `14.44.35207`.
    tools_version: String,
    /// Its `link.exe`.
    path: PathBuf,
} // End of struct MsvcLinker.

/// The installed Windows SDKs that hold an x64 `rc.exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsSdks {
    /// Their versions, in name order (never empty).
    versions: Vec<String>,
    /// The first of them, whose `rc.exe` `embed-resource` uses (it takes the first folder
    /// `read_dir` lists, and NTFS lists folders in name order).
    first_version: String,
    /// That version's x64 `rc.exe`.
    first_rc: PathBuf,
} // End of struct WindowsSdks.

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
    let file_time: Option<SystemTime> = release_file_time()?;
    let root: PathBuf = run::workspace_root();

    check_tools(signer.is_some())?;
    require_own_licenses(&root)?;

    let workspace: Workspace = workspace_metadata()?;
    let out: PathBuf = options
        .out
        .unwrap_or_else(|| default_out_dir(&workspace.target_dir));
    let build_envs: Vec<(String, String)> = reproducible_build_envs(&root, &workspace.target_dir)?;
    let release_dir: PathBuf = workspace.target_dir.join("release");
    let installer: PathBuf = installer_path(&release_dir);

    prepare_out_dir(&out)?;
    build_frontend()?;
    build_cli_and_helper(&build_envs)?;
    sign_sidecars(signer.as_ref(), &release_dir)?;

    let licenses: Vec<PathBuf> = write_licenses(&root, &workspace.packages, &out)?;

    stage_bundle_files(&root, &release_dir, &licenses)?;
    build_gui(signer.as_ref(), &build_envs)?;
    require_files(&release_executables(&release_dir), &installer)?;
    require_installer_contents(&release_dir)?;
    verify_signatures(signer.as_ref(), &release_dir, &installer)?;

    let installer_copy: PathBuf = out.join(file_name_of(&installer)?);

    copy_file(&installer, &installer_copy)?;

    let staging: PathBuf = portable_staging_dir(&workspace.target_dir);
    let zip: PathBuf = write_portable_zip(&release_dir, &licenses, file_time, &staging, &out)?;
    let sboms: Vec<PathBuf> = write_sboms(&root, &workspace.packages, &out)?;
    let toolchain: PathBuf = write_toolchain_record(&root, &out)?;
    let published: Vec<PathBuf> = [vec![installer_copy, zip, toolchain], licenses, sboms].concat();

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
            name: "rustc (names the target triple of the staged sidecars)",
            program: "rustc".to_owned(),
            probe: vec!["-vV"],
            must_succeed: true,
        },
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

/// Fails naming each of Candor's own license files missing from the workspace root.
fn require_own_licenses(root: &Path) -> Result<(), XtaskError> {
    let violations: Vec<String> = OWN_LICENSES
        .iter()
        .filter(|name| !root.join(name).is_file())
        .map(|name| format!("the workspace root has no {name}"))
        .collect();
    let is_complete = violations.is_empty();

    if is_complete {
        return Ok(());
    } // End of if is_complete.

    Err(XtaskError::Check {
        check: "Candor license files",
        violations,
    })
} // End of fn require_own_licenses.

/// The environment of every cargo build of the release: `CARGO_ENCODED_RUSTFLAGS` holding the
/// flags already set (`CARGO_ENCODED_RUSTFLAGS`, else `RUSTFLAGS`) plus `--remap-path-prefix`
/// for cargo's home, the workspace and the target folder. The variable overrides any
/// `rustflags` in `.cargo/config.toml` (Candor sets none there).
fn reproducible_build_envs(
    root: &Path,
    target_dir: &Path,
) -> Result<Vec<(String, String)>, XtaskError> {
    let base: Vec<String> = base_rustflags(
        std::env::var(ENCODED_RUSTFLAGS_VARIABLE).ok(),
        std::env::var(RUSTFLAGS_VARIABLE).ok(),
    );
    let home: Option<PathBuf> = cargo_home(
        std::env::var_os("CARGO_HOME"),
        std::env::var_os("USERPROFILE"),
    );
    let mut remaps: Vec<(String, &str)> = Vec::with_capacity(3);

    if let Some(home) = home {
        remaps.push((path_text(&home)?, CARGO_HOME_REMAP));
    } // End of if let home.

    // rustc applies the last matching prefix, so the target folder (often inside the
    // workspace) comes after the workspace.
    remaps.push((path_text(root)?, WORKSPACE_REMAP));
    remaps.push((path_text(target_dir)?, TARGET_REMAP));

    let flags: String = encoded_rustflags(&base, &remaps);

    Ok(vec![(ENCODED_RUSTFLAGS_VARIABLE.to_owned(), flags)])
} // End of fn reproducible_build_envs.

/// The rustc flags already set: the encoded variable wins over the plain one, as in cargo.
fn base_rustflags(encoded: Option<String>, plain: Option<String>) -> Vec<String> {
    match (encoded, plain) {
        (Some(encoded), _) => encoded
            .split(ENCODED_FLAG_SEPARATOR)
            .filter(|flag| !flag.is_empty())
            .map(str::to_owned)
            .collect(),
        (None, Some(plain)) => plain.split_whitespace().map(str::to_owned).collect(),
        (None, None) => Vec::new(),
    } // End of match encoded.
} // End of fn base_rustflags.

/// Cargo's home: `CARGO_HOME` when set, else `%USERPROFILE%\.cargo` (cargo's default).
fn cargo_home(cargo_home: Option<OsString>, user_profile: Option<OsString>) -> Option<PathBuf> {
    let from_variable: Option<PathBuf> = cargo_home
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);

    from_variable.or_else(|| {
        user_profile
            .filter(|value| !value.is_empty())
            .map(|profile| PathBuf::from(profile).join(".cargo"))
    })
} // End of fn cargo_home.

/// `base` followed by one `--remap-path-prefix=<from>=<to>` per remap, in the encoded form.
fn encoded_rustflags(base: &[String], remaps: &[(String, &str)]) -> String {
    let remap_flags: Vec<String> = remaps
        .iter()
        .map(|(from, to)| format!("--remap-path-prefix={from}={to}"))
        .collect();
    let separator: String = ENCODED_FLAG_SEPARATOR.to_string();

    [base, remap_flags.as_slice()].concat().join(&separator)
} // End of fn encoded_rustflags.

/// The time given to every file of the portable folder: `SOURCE_DATE_EPOCH` when set, else
/// the HEAD commit time; `None` (the zip keeps the build time) outside a git checkout.
///
/// # Errors
///
/// [`XtaskError::Usage`] when `SOURCE_DATE_EPOCH` is not whole seconds since 1970.
fn release_file_time() -> Result<Option<SystemTime>, XtaskError> {
    let variable: Option<String> = std::env::var(SOURCE_DATE_EPOCH_VARIABLE)
        .ok()
        .filter(|value| !value.trim().is_empty());
    let seconds: Option<u64> = match variable {
        Some(text) => {
            let Some(seconds) = parse_epoch(&text) else {
                return Err(XtaskError::Usage(format!(
                    "{SOURCE_DATE_EPOCH_VARIABLE} must be whole seconds since 1970, not {text:?}"
                )));
            }; // End of let-else seconds.

            Some(seconds)
        }
        None => head_commit_seconds(),
    }; // End of match variable.

    Ok(seconds.and_then(time_from_epoch))
} // End of fn release_file_time.

/// The HEAD commit time from `git log`, or `None` when git or the checkout is missing.
fn head_commit_seconds() -> Option<u64> {
    // A missing git or checkout is not an error: the zip then keeps the build time, and
    // the portable step says so.
    let output: Option<String> = run::capture("git", &["log", "-1", "--format=%ct", "HEAD"]).ok();

    output.as_deref().and_then(parse_epoch)
} // End of fn head_commit_seconds.

/// Whole seconds since 1970, surrounding whitespace allowed.
fn parse_epoch(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
} // End of fn parse_epoch.

/// The time `seconds` after 1970, or `None` past what the system clock can hold.
fn time_from_epoch(seconds: u64) -> Option<SystemTime> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
} // End of fn time_from_epoch.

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

/// `tauri build --bundles nsis --config <json> -- --locked` from `crates/candor-gui`, with the
/// reproducible build environment; see [`tauri_bundle_config`] for the override.
fn build_gui(
    signer: Option<&SignCommand>,
    build_envs: &[(String, String)],
) -> Result<(), XtaskError> {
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

    let config: String = tauri_bundle_config(signer, &license_file_names());
    let step: Step = Step {
        name: "tauri build (NSIS installer with candor.exe and candor-elevated.exe)".to_owned(),
        program: "node".to_owned(),
        args: tauri_build_args(&path_text(&script)?, &config),
        envs: tauri_envs(build_envs, signer.is_some()),
    };

    run_step_in(&step, &root.join(GUI_DIR))
} // End of fn build_gui.

/// The arguments of `node tauri.js build ...`.
fn tauri_build_args(script: &str, config: &str) -> Vec<String> {
    vec![
        script.to_owned(),
        "build".to_owned(),
        "--bundles".to_owned(),
        "nsis".to_owned(),
        "--config".to_owned(),
        config.to_owned(),
        "--".to_owned(),
        "--locked".to_owned(),
    ]
} // End of fn tauri_build_args.

/// The `--config` JSON of `tauri build`: the sidecars (`bundle.externalBin`), the license
/// files (`bundle.resources`, installed to `licenses\`) and, when signing, the sign command.
///
/// Given on the command line rather than in `tauri.conf.json`: tauri-build copies
/// `externalBin` and `resources` in every `cargo build` of candor-gui and fails when one is
/// missing, as the staged files are on a fresh clone and in the Rust-only CI jobs.
fn tauri_bundle_config(signer: Option<&SignCommand>, license_names: &[String]) -> String {
    let external_bin: Vec<Value> = SIDECAR_EXECUTABLES
        .iter()
        .map(|name| Value::from(format!("{SIDECAR_DIR}/{}", exe_stem(name))))
        .collect();
    let mut resources = serde_json::Map::new();

    for name in license_names {
        let path: String = format!("{LICENSES_DIR}/{name}");

        resources.insert(path.clone(), Value::from(path));
    } // End of for name.

    let mut bundle = serde_json::Map::new();

    bundle.insert("externalBin".to_owned(), Value::Array(external_bin));
    bundle.insert("resources".to_owned(), Value::Object(resources));
    if let Some(signer) = signer {
        bundle.insert(
            "windows".to_owned(),
            object("signCommand", signer.tauri_value()),
        );
    } // End of if let signer.

    object("bundle", Value::Object(bundle)).to_string()
} // End of fn tauri_bundle_config.

/// The environment of `tauri build`: the build environment, plus, when signing, the switch
/// that keeps Tauri from signing the sidecars again (this task signed them).
fn tauri_envs(build_envs: &[(String, String)], is_signing: bool) -> Vec<(String, String)> {
    let mut envs: Vec<(String, String)> = build_envs.to_vec();

    if is_signing {
        envs.push((SKIP_SIDECAR_SIGNING_VARIABLE.to_owned(), "true".to_owned()));
    } // End of if is_signing.

    envs
} // End of fn tauri_envs.

/// `cargo build --release --locked -p candor-cli -p candor-elevated`.
fn build_cli_and_helper(build_envs: &[(String, String)]) -> Result<(), XtaskError> {
    let step: Step = Step {
        envs: build_envs.to_vec(),
        ..Step::cargo(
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
        )
    };

    run::run_step(&step)
} // End of fn build_cli_and_helper.

/// `candor` for `candor.exe`.
fn exe_stem(name: &str) -> &str {
    name.strip_suffix(".exe").unwrap_or(name)
} // End of fn exe_stem.

/// The staged sidecar name Tauri looks for: `<stem>-<target triple>.exe`.
fn sidecar_file_name(name: &str, triple: &str) -> String {
    format!("{}-{triple}.exe", exe_stem(name))
} // End of fn sidecar_file_name.

/// The host target triple from `rustc -vV`, the one Tauri appends to sidecar names.
fn host_triple() -> Result<String, XtaskError> {
    let output: String = run::capture("rustc", &["-vV"])?;

    parse_host_triple(&output).ok_or_else(|| XtaskError::Check {
        check: "rustc host",
        violations: vec!["rustc -vV printed no host line".to_owned()],
    })
} // End of fn host_triple.

/// The `host: ` line of `rustc -vV`.
fn parse_host_triple(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("host: "))
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
} // End of fn parse_host_triple.

/// Copies the (signed) sidecars to `crates/candor-gui/binaries/<stem>-<triple>.exe` and the
/// license files to `crates/candor-gui/licenses/`, both gitignored, where the `--config`
/// override of `tauri build` picks them up. Existing staged files are overwritten.
fn stage_bundle_files(
    root: &Path,
    release_dir: &Path,
    licenses: &[PathBuf],
) -> Result<(), XtaskError> {
    let gui: PathBuf = root.join(GUI_DIR);
    let sidecar_dir: PathBuf = gui.join(SIDECAR_DIR);
    let license_dir: PathBuf = gui.join(LICENSES_DIR);
    let triple: String = host_triple()?;

    println!(
        "==> staging the sidecars and license files in {}",
        gui.display()
    );
    create_dir(&sidecar_dir)?;
    create_dir(&license_dir)?;
    for name in SIDECAR_EXECUTABLES {
        let staged: PathBuf = sidecar_dir.join(sidecar_file_name(name, &triple));

        copy_file(&release_dir.join(name), &staged)?;
    } // End of for name.
    for license in licenses {
        copy_file(license, &license_dir.join(file_name_of(license)?))?;
    } // End of for license.

    Ok(())
} // End of fn stage_bundle_files.

/// Where Tauri writes the NSIS script it compiles the installer from.
fn installer_script_path(release_dir: &Path) -> PathBuf {
    release_dir
        .join("nsis")
        .join(tauri_arch(std::env::consts::ARCH))
        .join("installer.nsi")
} // End of fn installer_script_path.

/// The files the installer must put in the installation folder (`\` separators).
fn expected_installed_files() -> Vec<String> {
    let executables = [GUI_EXE, CLI_EXE, ELEVATED_EXE]
        .iter()
        .map(|name| (*name).to_owned());
    let licenses = license_file_names()
        .into_iter()
        .map(|name| format!("{LICENSES_DIR}\\{name}"));

    executables.chain(licenses).collect()
} // End of fn expected_installed_files.

/// Fails naming every expected file the generated `installer.nsi` does not install.
fn require_installer_contents(release_dir: &Path) -> Result<(), XtaskError> {
    let script: PathBuf = installer_script_path(release_dir);
    let text: String =
        std::fs::read_to_string(&script).map_err(|source| io_error(&script, source))?;
    let violations: Vec<String> = missing_installed_files(&text, &expected_installed_files());
    let is_complete = violations.is_empty();

    if is_complete {
        return Ok(());
    } // End of if is_complete.

    Err(XtaskError::Check {
        check: "installer contents",
        violations,
    })
} // End of fn require_installer_contents.

/// One message per expected file the NSIS script does not install.
fn missing_installed_files(nsi: &str, expected: &[String]) -> Vec<String> {
    let installed: Vec<String> = installed_files(nsi);

    expected
        .iter()
        .filter(|name| !installed.contains(name))
        .map(|name| format!("the installer script installs no {name}"))
        .collect()
} // End of fn missing_installed_files.

/// The files a Tauri NSIS script installs: the main binary (`File "${MAINBINARYSRCPATH}"`)
/// and every `File /a "/oname=<name>" "<source>"` line (sidecars and resources).
fn installed_files(nsi: &str) -> Vec<String> {
    let main_binary: Option<String> = nsi
        .lines()
        .find_map(main_binary_source)
        .map(|source| last_path_part(source).to_owned());
    let mut files: Vec<String> = Vec::new();

    for line in nsi.lines() {
        let command: &str = line.trim();
        let is_main_binary = command == "File \"${MAINBINARYSRCPATH}\"";

        if is_main_binary {
            files.extend(main_binary.clone());
        } else if let Some(name) = file_output_name(command) {
            files.push(name.replace('/', "\\"));
        } // End of if is_main_binary.
    } // End of for line.

    files
} // End of fn installed_files.

/// The source path of `!define MAINBINARYSRCPATH "<path>"`.
fn main_binary_source(line: &str) -> Option<&str> {
    line.trim()
        .strip_prefix("!define MAINBINARYSRCPATH \"")
        .and_then(|rest| rest.strip_suffix('"'))
} // End of fn main_binary_source.

/// The `<name>` of `File /a "/oname=<name>" "<source>"`.
fn file_output_name(command: &str) -> Option<&str> {
    let rest: &str = command.strip_prefix("File ")?;
    let (_, after) = rest.split_once("\"/oname=")?;

    after.split('"').next()
} // End of fn file_output_name.

/// The last part of a path with `\` or `/` separators.
fn last_path_part(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
} // End of fn last_path_part.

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
    let arch: &str = tauri_arch(rust_arch);

    format!("{PRODUCT_NAME}_{version}_{arch}-setup.exe")
} // End of fn installer_name.

/// Tauri's name for a Rust architecture (installer name and NSIS folder).
fn tauri_arch(rust_arch: &str) -> &str {
    match rust_arch {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    } // End of match rust_arch.
} // End of fn tauri_arch.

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

/// Signs `candor.exe` and `candor-elevated.exe` before they are staged for the installer
/// (Tauri signs the GUI and the installer). Does nothing without a signing command.
fn sign_sidecars(signer: Option<&SignCommand>, release_dir: &Path) -> Result<(), XtaskError> {
    let Some(signer) = signer else {
        println!("==> signing skipped: {SIGN_COMMAND_VARIABLE} is not set (unsigned build)");
        return Ok(());
    }; // End of let-else signer.

    for name in SIDECAR_EXECUTABLES {
        let file: String = path_text(&release_dir.join(name))?;
        let step: Step = Step {
            name: format!("sign {name}"),
            program: signer.program.clone(),
            args: signer.args_for(&file),
            envs: Vec::new(),
        };

        run::run_step(&step)?;
    } // End of for name.

    Ok(())
} // End of fn sign_sidecars.

/// Runs `signtool verify /pa` on the three executables and the installer. Does nothing
/// without a signing command.
fn verify_signatures(
    signer: Option<&SignCommand>,
    release_dir: &Path,
    installer: &Path,
) -> Result<(), XtaskError> {
    let is_signing = signer.is_some();

    if !is_signing {
        return Ok(());
    } // End of if is_signing.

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
} // End of fn verify_signatures.

/// The license files of a release, in this order: Candor's own, one cargo-about report per
/// shipped package, the frontend's npm report.
fn license_file_names() -> Vec<String> {
    let own = OWN_LICENSES.iter().map(|name| (*name).to_owned());
    let reports = SHIPPED_PACKAGES
        .iter()
        .map(|package| cargo_license_report_name(package));

    own.chain(reports)
        .chain(std::iter::once(NPM_LICENSE_REPORT.to_owned()))
        .collect()
} // End of fn license_file_names.

/// `THIRD-PARTY-LICENSES-<package>.html`.
fn cargo_license_report_name(package: &str) -> String {
    format!("THIRD-PARTY-LICENSES-{package}.html")
} // End of fn cargo_license_report_name.

/// Writes `<out>\licenses\` (see [`license_file_names`]) and returns its files in that order.
fn write_licenses(
    root: &Path,
    packages: &[(String, PathBuf)],
    out: &Path,
) -> Result<Vec<PathBuf>, XtaskError> {
    let folder: PathBuf = out.join(LICENSES_DIR);
    let fetch: Step = Step::cargo("cargo fetch --locked", &["fetch", "--locked"]);

    create_dir(&folder)?;
    for name in OWN_LICENSES {
        copy_file(&root.join(name), &folder.join(name))?;
    } // End of for name.

    run::run_step(&fetch)?;
    for package in SHIPPED_PACKAGES {
        write_cargo_license_report(packages, package, &folder)?;
    } // End of for package.

    write_npm_license_report(&root.join(FRONTEND_DIR), &folder.join(NPM_LICENSE_REPORT))?;

    let files: Vec<PathBuf> = license_file_names()
        .iter()
        .map(|name| folder.join(name))
        .collect();

    Ok(files)
} // End of fn write_licenses.

/// `cargo about generate --frozen` for one shipped package's manifest (offline: license files
/// come from the crates `cargo fetch` put on disk), so crates that do not ship are left out.
fn write_cargo_license_report(
    packages: &[(String, PathBuf)],
    package: &str,
    folder: &Path,
) -> Result<(), XtaskError> {
    let package_dir: &Path = package_folder(packages, package)
        .ok_or_else(|| XtaskError::Metadata(format!("the workspace has no package {package}")))?;
    let manifest: String = path_text(&package_dir.join("Cargo.toml"))?;
    let report: String = path_text(&folder.join(cargo_license_report_name(package)))?;
    let step: Step = Step::cargo(
        &format!("license report of {package} (cargo about)"),
        &[
            "about",
            "generate",
            "--frozen",
            "--fail",
            "-c",
            "about.toml",
            "-m",
            manifest.as_str(),
            "-o",
            report.as_str(),
            "about.hbs",
        ],
    );

    run::run_step(&step)
} // End of fn write_cargo_license_report.

/// Writes the license files of the frontend's production npm packages (from
/// `package-lock.json` and the `node_modules` that `npm ci` installed) to `report`.
fn write_npm_license_report(frontend: &Path, report: &Path) -> Result<(), XtaskError> {
    let packages: Vec<NpmPackage> = npm_production_packages(&read_npm_lock(frontend)?)?;
    let sections: Vec<NpmLicenseSection> = npm_license_sections(frontend, packages)?;

    println!("==> license report of the frontend's npm packages");
    std::fs::write(report, format_npm_licenses(&sections))
        .map_err(|source| io_error(report, source))
} // End of fn write_npm_license_report.

/// The frontend's `package-lock.json`, parsed.
fn read_npm_lock(frontend: &Path) -> Result<Value, XtaskError> {
    let lock_path: PathBuf = frontend.join(NPM_LOCK_FILE);
    let lock_text: String =
        std::fs::read_to_string(&lock_path).map_err(|source| io_error(&lock_path, source))?;

    serde_json::from_str(&lock_text)
        .map_err(|failure| XtaskError::Metadata(format!("{NPM_LOCK_FILE}: {failure}")))
} // End of fn read_npm_lock.

/// The production packages of a lockfile-v3 `package-lock.json` (the root, links and
/// dev-only packages left out, as `npm sbom --omit dev` does), sorted by name and version.
fn npm_production_packages(lock: &Value) -> Result<Vec<NpmPackage>, XtaskError> {
    let entries: &serde_json::Map<String, Value> = lock
        .get("packages")
        .and_then(Value::as_object)
        .ok_or_else(|| XtaskError::Metadata(format!("{NPM_LOCK_FILE} has no packages object")))?;
    let mut packages: Vec<NpmPackage> = Vec::with_capacity(entries.len());

    for (folder, entry) in entries {
        let is_root = folder.is_empty();
        let is_dev = json_flag(entry, "dev");
        let is_link = json_flag(entry, "link");
        let is_skipped = is_root || is_dev || is_link;

        if is_skipped {
            continue;
        } // End of if is_skipped.

        packages.push(npm_package(folder, entry));
    } // End of for folder.

    packages.sort_by(|left, right| {
        (left.name.as_str(), left.version.as_str())
            .cmp(&(right.name.as_str(), right.version.as_str()))
    });
    Ok(packages)
} // End of fn npm_production_packages.

/// One lock entry as an [`NpmPackage`]; the name comes from the folder when the entry has none.
fn npm_package(folder: &str, entry: &Value) -> NpmPackage {
    let folder_name: &str = folder
        .rsplit_once("node_modules/")
        .map_or(folder, |(_, name)| name);
    let name: &str = entry
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(folder_name);
    let version: &str = entry.get("version").and_then(Value::as_str).unwrap_or("");
    let license: &str = entry
        .get("license")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");

    NpmPackage {
        name: name.to_owned(),
        version: version.to_owned(),
        license: license.to_owned(),
        folder: folder.to_owned(),
        is_optional: json_flag(entry, "optional"),
    }
} // End of fn npm_package.

/// True when the JSON object has `key: true`.
fn json_flag(entry: &Value, key: &str) -> bool {
    entry.get(key).and_then(Value::as_bool).unwrap_or(false)
} // End of fn json_flag.

/// Reads each package's license files; an optional package npm did not install (another
/// platform's) is left out, a missing required one is an error.
fn npm_license_sections(
    frontend: &Path,
    packages: Vec<NpmPackage>,
) -> Result<Vec<NpmLicenseSection>, XtaskError> {
    let mut sections: Vec<NpmLicenseSection> = Vec::with_capacity(packages.len());

    for package in packages {
        let folder: PathBuf = frontend.join(&package.folder);
        let is_installed = folder.is_dir();
        let is_skipped = !is_installed && package.is_optional;

        if is_skipped {
            continue;
        } // End of if is_skipped.

        if !is_installed {
            return Err(XtaskError::Check {
                check: "npm licenses",
                violations: vec![format!(
                    "{} is not installed (run npm ci)",
                    folder.display()
                )],
            });
        } // End of if is_installed.

        let files: Vec<(String, String)> = read_license_files(&folder)?;

        sections.push(NpmLicenseSection { package, files });
    } // End of for package.

    Ok(sections)
} // End of fn npm_license_sections.

/// Every license file directly in `folder` (see [`is_license_file_name`]), sorted by name,
/// with its text (invalid UTF-8 replaced, LF line ends).
fn read_license_files(folder: &Path) -> Result<Vec<(String, String)>, XtaskError> {
    let entries: std::fs::ReadDir =
        std::fs::read_dir(folder).map_err(|source| io_error(folder, source))?;
    let mut files: Vec<(String, String)> = Vec::new();

    for entry in entries {
        let path: PathBuf = entry.map_err(|source| io_error(folder, source))?.path();
        let name: String = file_name_of(&path)?.to_string_lossy().into_owned();
        let is_license = is_license_file_name(&name) && path.is_file();

        if is_license {
            let bytes: Vec<u8> = std::fs::read(&path).map_err(|source| io_error(&path, source))?;
            let text: String = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");

            files.push((name, text));
        } // End of if is_license.
    } // End of for entry.

    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
} // End of fn read_license_files.

/// True for `LICENSE*`, `LICENCE*`, `COPYING*` and `NOTICE*`, in any case.
fn is_license_file_name(name: &str) -> bool {
    let upper: String = name.to_ascii_uppercase();

    NPM_LICENSE_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
} // End of fn is_license_file_name.

/// The npm license report: a heading, then per package its name, version, declared license
/// and the text of each license file it ships (LF line ends).
fn format_npm_licenses(sections: &[NpmLicenseSection]) -> String {
    let rule: String = "-".repeat(72);
    let mut text: String = String::from(
        "Candor GUI frontend: third-party npm packages\n\
         =============================================\n\n\
         The production npm packages of crates/candor-gui/frontend (package-lock.json without\n\
         dev dependencies, as in the npm SBOM); Vite bundles the code candor-gui.exe uses into\n\
         it. Each section gives the license files the package ships.\n",
    );

    for section in sections {
        let package: &NpmPackage = &section.package;
        let has_files = !section.files.is_empty();
        let heading: String = format!(
            "\n{rule}\n{} {} - {}\n{rule}\n",
            package.name, package.version, package.license
        );

        text.push_str(&heading);
        if has_files {
            for (name, body) in &section.files {
                let ends_with_newline = body.ends_with('\n');
                let ending: &str = if ends_with_newline { "" } else { "\n" };
                let file_text: String = format!("\n[{name}]\n{body}{ending}");

                text.push_str(&file_text);
            } // End of for name.
        } else {
            let no_file_note: String = format!(
                "\nThe package ships no license file; it declares the license {}.\n",
                package.license
            );

            text.push_str(&no_file_note);
        } // End of if has_files.
    } // End of for section.

    text
} // End of fn format_npm_licenses.

/// The portable folder's entries, relative to it, in the order they are written.
fn portable_entries() -> Vec<String> {
    let executables = PORTABLE_EXECUTABLES.iter().map(|name| (*name).to_owned());
    let licenses = license_file_names()
        .into_iter()
        .map(|name| format!("{LICENSES_DIR}/{name}"));

    executables
        .chain(std::iter::once(PORTABLE_MARKER.to_owned()))
        .chain(licenses)
        .collect()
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

/// `<target dir>\candor-portable-staging`: where the portable folder is assembled before it is
/// zipped, so the output folder holds only published files.
fn portable_staging_dir(target_dir: &Path) -> PathBuf {
    target_dir.join(PORTABLE_STAGING_DIR)
} // End of fn portable_staging_dir.

/// Assembles `Candor-<version>-portable\` in `staging` (emptied first, so no file of an
/// earlier run is zipped), gives every entry `file_time` (when known) and zips it with
/// `tar.exe -a` into `out`, which receives only the zip.
fn write_portable_zip(
    release_dir: &Path,
    licenses: &[PathBuf],
    file_time: Option<SystemTime>,
    staging: &Path,
    out: &Path,
) -> Result<PathBuf, XtaskError> {
    let folder_name: String = portable_folder_name();
    let folder: PathBuf = staging.join(&folder_name);
    let zip_name: String = format!("{folder_name}.zip");
    let zip: PathBuf = out.join(zip_name);

    reset_folder(staging)?;
    fill_portable_folder(release_dir, licenses, &folder)?;
    require_portable_entries(&folder)?;
    match file_time {
        Some(time) => set_tree_times(&folder, time)?,
        None => println!(
            "==> file times kept: no {SOURCE_DATE_EPOCH_VARIABLE} and no git commit, so the zip \
             is not reproducible"
        ),
    } // End of match file_time.

    let step: Step = portable_zip_step(&zip, staging, &folder_name)?;

    run::run_step(&step)?;
    Ok(zip)
} // End of fn write_portable_zip.

/// Removes `folder` and everything in it, when it exists, and creates it again empty.
fn reset_folder(folder: &Path) -> Result<(), XtaskError> {
    let is_existing = folder.exists();

    if is_existing {
        std::fs::remove_dir_all(folder).map_err(|source| io_error(folder, source))?;
    } // End of if is_existing.

    create_dir(folder)
} // End of fn reset_folder.

/// Copies the three executables and the license files into `folder` (`licenses\` for the
/// latter) and writes `portable.marker`.
fn fill_portable_folder(
    release_dir: &Path,
    licenses: &[PathBuf],
    folder: &Path,
) -> Result<(), XtaskError> {
    let license_dir: PathBuf = folder.join(LICENSES_DIR);

    create_dir(&license_dir)?;
    for name in PORTABLE_EXECUTABLES {
        let from: PathBuf = release_dir.join(name);
        let to: PathBuf = folder.join(name);

        copy_file(&from, &to)?;
    } // End of for name.

    let marker: PathBuf = folder.join(PORTABLE_MARKER);

    std::fs::write(&marker, MARKER_TEXT).map_err(|source| io_error(&marker, source))?;
    for license in licenses {
        let license_name: &std::ffi::OsStr = file_name_of(license)?;
        let to: PathBuf = license_dir.join(license_name);

        copy_file(license, &to)?;
    } // End of for license.

    Ok(())
} // End of fn fill_portable_folder.

/// The `tar.exe -a` step that zips `staging\<folder_name>` into `zip`.
fn portable_zip_step(zip: &Path, staging: &Path, folder_name: &str) -> Result<Step, XtaskError> {
    let zip_text: String = path_text(zip)?;
    let staging_text: String = path_text(staging)?;
    let name: String = "portable zip (tar.exe -a)".to_owned();
    let program: String = system_tool("tar.exe");
    let args: Vec<String> = zip_args(&zip_text, &staging_text, folder_name);
    // The zip's DOS times are local times: UTC keeps them the same in every time zone.
    let envs: Vec<(String, String)> = vec![("TZ".to_owned(), "UTC0".to_owned())];

    Ok(Step {
        name,
        program,
        args,
        envs,
    })
} // End of fn portable_zip_step.

/// Gives every file and folder under `folder`, and `folder` itself, the modified and accessed
/// time `time` (and on Windows the created time), folders after their content.
fn set_tree_times(folder: &Path, time: SystemTime) -> Result<(), XtaskError> {
    let entries: std::fs::ReadDir =
        std::fs::read_dir(folder).map_err(|source| io_error(folder, source))?;

    for entry in entries {
        let path: PathBuf = entry.map_err(|source| io_error(folder, source))?.path();
        let is_folder = path.is_dir();

        if is_folder {
            set_tree_times(&path, time)?;
        } else {
            set_times(&path, time)?;
        } // End of if is_folder.
    } // End of for entry.

    set_times(folder, time)
} // End of fn set_tree_times.

/// Sets the times of one file or folder.
fn set_times(path: &Path, time: SystemTime) -> Result<(), XtaskError> {
    let handle: std::fs::File = open_for_times(path).map_err(|source| io_error(path, source))?;

    handle
        .set_times(file_times(time))
        .map_err(|source| io_error(path, source))
} // End of fn set_times.

/// A handle that may change the times of a file or a folder.
#[cfg(windows)]
fn open_for_times(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
} // End of fn open_for_times.

/// A handle that may change the times of a file or a folder (its owner may, read-only).
#[cfg(not(windows))]
fn open_for_times(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
} // End of fn open_for_times.

/// Modified, accessed and created time `time`.
#[cfg(windows)]
fn file_times(time: SystemTime) -> FileTimes {
    use std::os::windows::fs::FileTimesExt;

    FileTimes::new()
        .set_modified(time)
        .set_accessed(time)
        .set_created(time)
} // End of fn file_times.

/// Modified and accessed time `time`.
#[cfg(not(windows))]
fn file_times(time: SystemTime) -> FileTimes {
    FileTimes::new().set_modified(time).set_accessed(time)
} // End of fn file_times.

/// `tar.exe -a -c -f <zip> -C <parent> <folder>`: `-a` picks ZIP from the file name.
fn zip_args(zip: &str, parent: &str, folder_name: &str) -> Vec<String> {
    vec![
        "-a".to_owned(),
        "-c".to_owned(),
        "-f".to_owned(),
        zip.to_owned(),
        "-C".to_owned(),
        parent.to_owned(),
        folder_name.to_owned(),
    ]
} // End of fn zip_args.

/// Writes `<out>\sbom\`: the shipped packages' `cargo cyclonedx` SBOMs and the frontend's
/// production npm SBOM; returns them.
fn write_sboms(
    root: &Path,
    packages: &[(String, PathBuf)],
    out: &Path,
) -> Result<Vec<PathBuf>, XtaskError> {
    let sbom_dir: PathBuf = out.join(SBOM_DIR);

    create_dir(&sbom_dir)?;

    let mut published: Vec<PathBuf> = write_cargo_sboms(packages, &sbom_dir)?;

    published.push(write_frontend_sbom(root, &sbom_dir)?);
    Ok(published)
} // End of fn write_sboms.

/// Deletes stale `*.cdx.json` files from the package folders, runs
/// `cargo cyclonedx --format json`, moves the shipped packages' SBOMs into `sbom_dir` (each
/// shipped package must have one) and deletes the others.
fn write_cargo_sboms(
    packages: &[(String, PathBuf)],
    sbom_dir: &Path,
) -> Result<Vec<PathBuf>, XtaskError> {
    let folders: Vec<&Path> = packages
        .iter()
        .map(|(_, folder)| folder.as_path())
        .collect();

    for stale in sbom_files(&folders)? {
        println!("==> removing the stale SBOM {}", stale.display());
        std::fs::remove_file(&stale).map_err(|source| io_error(&stale, source))?;
    } // End of for stale.

    let step: Step = Step::cargo("SBOM (cargo cyclonedx)", &["cyclonedx", "--format", "json"]);

    run::run_step(&step)?;

    let created: Vec<PathBuf> = sbom_files(&folders)?;

    require_shipped_sboms(packages, &created)?;

    let (shipped, unshipped): (Vec<PathBuf>, Vec<PathBuf>) = created
        .into_iter()
        .partition(|file| is_shipped_sbom(packages, file));
    let mut moved: Vec<PathBuf> = Vec::with_capacity(shipped.len());

    for file in &unshipped {
        std::fs::remove_file(file).map_err(|source| io_error(file, source))?;
    } // End of for file.
    for file in &shipped {
        let target: PathBuf = sbom_dir.join(file_name_of(file)?);

        move_file(file, &target)?;
        moved.push(target);
    } // End of for file.

    Ok(moved)
} // End of fn write_cargo_sboms.

/// The frontend's SBOM in `sbom_dir`: `npm sbom --sbom-format cyclonedx` of the whole tree,
/// kept to the production packages of `package-lock.json` (matched by the component property
/// `cdx:npm:package:path`). Not `npm sbom --omit dev`: npm 10.9 also drops a production
/// package that a dev package reaches too (vue and everything below it).
fn write_frontend_sbom(root: &Path, sbom_dir: &Path) -> Result<PathBuf, XtaskError> {
    println!("==> SBOM of the frontend (npm sbom, production packages)");

    let text: String = run::capture(
        npm_program(),
        &[
            "sbom",
            "--sbom-format",
            "cyclonedx",
            "--prefix",
            FRONTEND_DIR,
        ],
    )?;
    let bom: Value = parse_cyclonedx(&text)?;
    let packages: Vec<NpmPackage> =
        npm_production_packages(&read_npm_lock(&root.join(FRONTEND_DIR))?)?;
    let folders: Vec<&str> = packages
        .iter()
        .map(|package| package.folder.as_str())
        .collect();
    let production: Value = production_sbom(&bom, &folders);
    let violations: Vec<String> = missing_sbom_packages(&production, &packages);
    let is_complete = violations.is_empty();

    if !is_complete {
        return Err(XtaskError::Check {
            check: "SBOM",
            violations,
        });
    } // End of if is_complete.

    let file: PathBuf = sbom_dir.join(NPM_SBOM);
    let json: String = serde_json::to_string_pretty(&production)
        .map_err(|failure| XtaskError::Metadata(format!("{NPM_SBOM}: {failure}")))?;

    std::fs::write(&file, json).map_err(|source| io_error(&file, source))?;
    Ok(file)
} // End of fn write_frontend_sbom.

/// The JSON of a CycloneDX SBOM (`"bomFormat": "CycloneDX"`).
fn parse_cyclonedx(text: &str) -> Result<Value, XtaskError> {
    let bom: Option<Value> = serde_json::from_str::<Value>(text).ok();
    let is_cyclonedx = bom
        .as_ref()
        .and_then(|value| value.get("bomFormat"))
        .and_then(Value::as_str)
        .is_some_and(|format| format == "CycloneDX");

    match bom {
        Some(value) if is_cyclonedx => Ok(value),
        _ => Err(XtaskError::Check {
            check: "SBOM",
            violations: vec!["npm sbom printed no CycloneDX JSON for the frontend".to_owned()],
        }),
    } // End of match bom.
} // End of fn parse_cyclonedx.

/// `bom` with only the components whose package path is in `folders`, and only the
/// dependency entries (and their `dependsOn` refs) of the kept components and the root.
fn production_sbom(bom: &Value, folders: &[&str]) -> Value {
    let components: Vec<Value> = json_array(bom, "components")
        .iter()
        .filter(|component| component_path(component).is_some_and(|path| folders.contains(&path)))
        .cloned()
        .collect();
    let root_ref: Option<&str> = bom
        .get("metadata")
        .and_then(|metadata| metadata.get("component"))
        .and_then(bom_ref);
    let kept_refs: Vec<&str> = components
        .iter()
        .filter_map(bom_ref)
        .chain(root_ref)
        .collect();
    let dependencies: Vec<Value> = json_array(bom, "dependencies")
        .iter()
        .filter(|entry| dependency_ref(entry).is_some_and(|name| kept_refs.contains(&name)))
        .map(|entry| kept_dependency(entry, &kept_refs))
        .collect();
    let mut production: Value = bom.clone();

    if let Some(object) = production.as_object_mut() {
        object.insert("components".to_owned(), Value::Array(components));
        object.insert("dependencies".to_owned(), Value::Array(dependencies));
    } // End of if let object.

    production
} // End of fn production_sbom.

/// One dependency entry with only the `dependsOn` refs in `kept_refs`.
fn kept_dependency(entry: &Value, kept_refs: &[&str]) -> Value {
    let depends_on: Vec<Value> = json_array(entry, "dependsOn")
        .iter()
        .filter(|target| {
            target
                .as_str()
                .is_some_and(|name| kept_refs.contains(&name))
        })
        .cloned()
        .collect();
    let mut kept: Value = entry.clone();

    if let Some(object) = kept.as_object_mut() {
        object.insert("dependsOn".to_owned(), Value::Array(depends_on));
    } // End of if let object.

    kept
} // End of fn kept_dependency.

/// One message per installed production package the SBOM does not list.
fn missing_sbom_packages(bom: &Value, packages: &[NpmPackage]) -> Vec<String> {
    let paths: Vec<&str> = json_array(bom, "components")
        .iter()
        .filter_map(component_path)
        .collect();

    packages
        .iter()
        .filter(|package| !package.is_optional && !paths.contains(&package.folder.as_str()))
        .map(|package| format!("npm sbom lists no {} {}", package.name, package.version))
        .collect()
} // End of fn missing_sbom_packages.

/// The array `key` of a JSON object, empty when it has none.
fn json_array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
} // End of fn json_array.

/// The `cdx:npm:package:path` property of an npm SBOM component.
fn component_path(component: &Value) -> Option<&str> {
    json_array(component, "properties")
        .iter()
        .find(|property| {
            property.get("name").and_then(Value::as_str) == Some("cdx:npm:package:path")
        })
        .and_then(|property| property.get("value"))
        .and_then(Value::as_str)
} // End of fn component_path.

/// The `bom-ref` of a component.
fn bom_ref(component: &Value) -> Option<&str> {
    component.get("bom-ref").and_then(Value::as_str)
} // End of fn bom_ref.

/// The `ref` of a dependency entry.
fn dependency_ref(entry: &Value) -> Option<&str> {
    entry.get("ref").and_then(Value::as_str)
} // End of fn dependency_ref.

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
    let folder: Option<&Path> = package_folder(packages, name);

    folder.is_some_and(|folder| created.iter().any(|file| file.parent() == Some(folder)))
} // End of fn has_sbom_for.

/// True when `file` lies directly in the folder of a shipped package.
fn is_shipped_sbom(packages: &[(String, PathBuf)], file: &Path) -> bool {
    SHIPPED_PACKAGES
        .iter()
        .filter_map(|name| package_folder(packages, name))
        .any(|folder| file.parent() == Some(folder))
} // End of fn is_shipped_sbom.

/// The folder of the workspace package `name`.
fn package_folder<'a>(packages: &'a [(String, PathBuf)], name: &str) -> Option<&'a Path> {
    packages
        .iter()
        .find(|(package, _)| package == name)
        .map(|(_, folder)| folder.as_path())
} // End of fn package_folder.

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

/// Writes `<out>\toolchain.txt`, the record of the tools that built this release.
fn write_toolchain_record(root: &Path, out: &Path) -> Result<PathBuf, XtaskError> {
    let entries: Vec<ToolchainEntry> = toolchain_entries(root);
    let text: String = format_toolchain(&entries);
    let record: PathBuf = out.join(TOOLCHAIN_FILE);

    std::fs::write(&record, text).map_err(|source| io_error(&record, source))?;
    Ok(record)
} // End of fn write_toolchain_record.

/// Every section of `toolchain.txt`: Rust, the MSVC linker, the Windows SDK, Node.js and npm,
/// the Tauri CLI, then the cargo tools.
fn toolchain_entries(root: &Path) -> Vec<ToolchainEntry> {
    let cargo: String = run::cargo();
    let sdks: Result<WindowsSdks, String> = find_windows_sdks();
    let sdks_view: Result<&WindowsSdks, &str> = sdks.as_ref().map_err(String::as_str);
    let mut entries: Vec<ToolchainEntry> = vec![
        command_entry("rustc -vV", "rustc", &["-vV"]),
        command_entry("cargo -V", &cargo, &["-V"]),
        linker_entry(),
        resource_compiler_entry(sdks_view),
        sdk_versions_entry(sdks_view),
        command_entry("node --version", "node", &["--version"]),
        command_entry("npm --version", npm_program(), &["--version"]),
        tauri_cli_entry(root),
    ];

    for tool in RECORDED_CARGO_TOOLS {
        let heading: String = format!("cargo {tool} --version");
        let entry: ToolchainEntry = command_entry(&heading, &cargo, &[tool, "--version"]);

        entries.push(entry);
    } // End of for tool.

    entries
} // End of fn toolchain_entries.

/// The section for `program args`, which must exit with success.
fn command_entry(heading: &str, program: &str, args: &[&str]) -> ToolchainEntry {
    let answer: Result<ProbeOutput, String> = probe(Path::new(program), args);
    let text: String = match answer {
        Ok(output) => success_text(output),
        Err(why) => format!("{UNAVAILABLE_PREFIX}{why}"),
    }; // End of match answer.

    ToolchainEntry {
        heading: heading.to_owned(),
        text,
    }
} // End of fn command_entry.

/// The text of a probe that had to succeed, or why it did not.
fn success_text(output: ProbeOutput) -> String {
    if output.is_success {
        output.text
    } else {
        let reason: &str = first_line(&output.text);

        format!("{UNAVAILABLE_PREFIX}it exited with an error ({reason})")
    } // End of if is_success.
} // End of fn success_text.

/// The section for a Microsoft tool: the first line it prints, its banner with the version,
/// whatever its exit code (`link.exe` with no input prints the banner and exits with an error).
fn banner_entry(heading: String, program: &Path, args: &[&str]) -> ToolchainEntry {
    let answer: Result<ProbeOutput, String> = probe(program, args);
    let text: String = match answer {
        Ok(output) => banner_text(&output.text),
        Err(why) => format!("{UNAVAILABLE_PREFIX}{why}"),
    }; // End of match answer.

    ToolchainEntry { heading, text }
} // End of fn banner_entry.

/// The banner (the first line printed), or a note that the tool printed nothing.
fn banner_text(text: &str) -> String {
    let banner: &str = first_line(text);
    let is_silent = banner.is_empty();

    if is_silent {
        format!("{UNAVAILABLE_PREFIX}it printed nothing")
    } else {
        banner.to_owned()
    } // End of if is_silent.
} // End of fn banner_text.

/// A section for a tool that could not be found.
fn unavailable_entry(heading: &str, why: &str) -> ToolchainEntry {
    ToolchainEntry {
        heading: heading.to_owned(),
        text: format!("{UNAVAILABLE_PREFIX}{why}"),
    }
} // End of fn unavailable_entry.

/// The first line of `text` (empty for empty text).
fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default().trim()
} // End of fn first_line.

/// Starts `program args` from the workspace root with no input and returns what it printed,
/// whatever its exit code; `Err` says why it could not start.
fn probe(program: &Path, args: &[&str]) -> Result<ProbeOutput, String> {
    let output: std::process::Output = Command::new(program)
        .args(args)
        .current_dir(run::workspace_root())
        .stdin(Stdio::null())
        .output()
        .map_err(|failure| format!("could not start {}: {failure}", program.display()))?;
    let stdout: String = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr: String = String::from_utf8_lossy(&output.stderr).into_owned();
    let joined: String = format!("{stdout}\n{stderr}");
    let text: String = joined.replace("\r\n", "\n").trim().to_owned();
    let is_success = output.status.success();

    Ok(ProbeOutput { is_success, text })
} // End of fn probe.

/// The `link.exe` section: the banner of the x64 linker of the latest Visual Studio with the
/// MSVC x64 tools, the one cargo links with outside a developer prompt.
fn linker_entry() -> ToolchainEntry {
    let linker: Result<MsvcLinker, String> = find_msvc_linker();

    match linker {
        Ok(found) => {
            let heading: String = format!("link.exe (MSVC tools {})", found.tools_version);

            banner_entry(heading, &found.path, &[])
        }
        Err(why) => unavailable_entry("link.exe (MSVC tools)", &why),
    } // End of match linker.
} // End of fn linker_entry.

/// The x64 `link.exe` that vswhere and the MSVC tools version point to.
fn find_msvc_linker() -> Result<MsvcLinker, String> {
    let install: PathBuf = visual_studio_folder()?;
    let tools_version: String = msvc_tools_version(&install)?;
    let path: PathBuf = install
        .join(VC_TOOLS_DIR)
        .join(&tools_version)
        .join(X64_LINKER_RELATIVE);

    Ok(MsvcLinker {
        tools_version,
        path,
    })
} // End of fn find_msvc_linker.

/// The folder of the latest Visual Studio with [`VC_TOOLS_COMPONENT`], from vswhere.
fn visual_studio_folder() -> Result<PathBuf, String> {
    let program_files: OsString = std::env::var_os("ProgramFiles(x86)")
        .ok_or_else(|| "the ProgramFiles(x86) variable is not set".to_owned())?;
    let vswhere: PathBuf = Path::new(&program_files).join(VSWHERE_RELATIVE);
    let args: [&str; 8] = [
        "-latest",
        "-products",
        "*",
        "-requires",
        VC_TOOLS_COMPONENT,
        "-property",
        "installationPath",
        "-utf8",
    ];
    let output: ProbeOutput = probe(&vswhere, &args)?;
    let folder: &str = first_line(&output.text);
    let is_found = output.is_success && !folder.is_empty();

    if is_found {
        Ok(PathBuf::from(folder))
    } else {
        Err(format!(
            "vswhere found no Visual Studio with {VC_TOOLS_COMPONENT}"
        ))
    } // End of if is_found.
} // End of fn visual_studio_folder.

/// The MSVC tools version: [`VC_TOOLS_VERSION_VARIABLE`] when a developer prompt set it, else
/// the Visual Studio default (the order cargo's linker search uses).
fn msvc_tools_version(install: &Path) -> Result<String, String> {
    let from_variable: Option<String> = std::env::var(VC_TOOLS_VERSION_VARIABLE)
        .ok()
        .map(|version| version.trim().to_owned())
        .filter(|version| !version.is_empty());

    if let Some(version) = from_variable {
        return Ok(version);
    } // End of if let from_variable.

    let file: PathBuf = install.join(VC_TOOLS_VERSION_FILE);
    let text: String = std::fs::read_to_string(&file)
        .map_err(|failure| format!("could not read {}: {failure}", file.display()))?;
    let version: &str = first_line(&text);
    let is_named = !version.is_empty();

    if is_named {
        Ok(version.to_owned())
    } else {
        Err(format!("{} names no version", file.display()))
    } // End of if is_named.
} // End of fn msvc_tools_version.

/// The `rc.exe` section: the banner of the resource compiler `embed-resource` uses, the one an
/// `RC` variable names, else the x64 `rc.exe` of the first Windows SDK in name order.
fn resource_compiler_entry(sdks: Result<&WindowsSdks, &str>) -> ToolchainEntry {
    // Without the host triple only the plain RC variable can be checked, which is still right
    // for a PC that sets none; the triple's own failure shows in the rustc section.
    let triple: Option<String> = host_triple().ok();
    let overridden: Option<(String, PathBuf)> = rc_override(triple.as_deref());

    match (overridden, sdks) {
        (Some((variable, rc)), _) => {
            let heading: String = format!("rc.exe (named by {variable})");

            banner_entry(heading, &rc, &["/?"])
        }
        (None, Ok(found)) => {
            let heading: String = format!(
                "rc.exe (Windows SDK {}, the first in name order, which embed-resource uses)",
                found.first_version
            );

            banner_entry(heading, &found.first_rc, &["/?"])
        }
        (None, Err(why)) => unavailable_entry("rc.exe (Windows SDK)", why),
    } // End of match overridden.
} // End of fn resource_compiler_entry.

/// The section listing every installed Windows SDK with an x64 `rc.exe` (the linker takes its
/// libraries from the newest).
fn sdk_versions_entry(sdks: Result<&WindowsSdks, &str>) -> ToolchainEntry {
    let heading: &str = "Windows SDK versions installed (with an x64 rc.exe)";

    match sdks {
        Ok(found) => ToolchainEntry {
            heading: heading.to_owned(),
            text: found.versions.join("\n"),
        },
        Err(why) => unavailable_entry(heading, why),
    } // End of match sdks.
} // End of fn sdk_versions_entry.

/// The first `RC_<triple>`, `RC_<triple with _>` or `RC` variable that is set and not empty,
/// with its value.
fn rc_override(triple: Option<&str>) -> Option<(String, PathBuf)> {
    rc_variable_names(triple)
        .into_iter()
        .find_map(|name| non_empty_variable(&name).map(|value| (name, PathBuf::from(value))))
} // End of fn rc_override.

/// The resource compiler variables `embed-resource` reads, in its order.
fn rc_variable_names(triple: Option<&str>) -> Vec<String> {
    let mut names: Vec<String> = Vec::with_capacity(3);

    if let Some(triple) = triple {
        let exact: String = format!("{RC_VARIABLE}_{triple}");
        let underscored: String = format!("{RC_VARIABLE}_{}", triple.replace('-', "_"));

        names.push(exact);
        names.push(underscored);
    } // End of if let triple.

    names.push(RC_VARIABLE.to_owned());
    names
} // End of fn rc_variable_names.

/// The variable's value when it is set and not empty.
fn non_empty_variable(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
} // End of fn non_empty_variable.

/// The installed Windows SDKs with an x64 `rc.exe`, from the [`KITS_ROOT_VALUE`] folder.
fn find_windows_sdks() -> Result<WindowsSdks, String> {
    let bin: PathBuf = kits_root()?.join("bin");
    let entries: std::fs::ReadDir = std::fs::read_dir(&bin)
        .map_err(|failure| format!("could not list {}: {failure}", bin.display()))?;
    let mut versions: Vec<String> = Vec::new();

    // An entry that cannot be read is left out: this is a record, not a gate.
    for entry in entries.flatten() {
        let name: String = entry.file_name().to_string_lossy().into_owned();
        let has_rc = bin.join(&name).join(SDK_X64_RC_RELATIVE).is_file();

        if has_rc {
            versions.push(name);
        } // End of if has_rc.
    } // End of for entry.

    versions.sort();

    let Some(first_version) = versions.first().cloned() else {
        return Err(format!("no x64 rc.exe under {}", bin.display()));
    }; // End of let-else first_version.
    let first_rc: PathBuf = bin.join(&first_version).join(SDK_X64_RC_RELATIVE);

    Ok(WindowsSdks {
        versions,
        first_version,
        first_rc,
    })
} // End of fn find_windows_sdks.

/// The Windows 10 and later SDK root folder, read with `reg query`.
fn kits_root() -> Result<PathBuf, String> {
    let reg: String = system_tool("reg.exe");
    let output: ProbeOutput = probe(
        Path::new(&reg),
        &["query", KITS_ROOTS_KEY, "/v", KITS_ROOT_VALUE],
    )?;

    parse_kits_root(&output.text)
        .ok_or_else(|| format!("{KITS_ROOTS_KEY} has no {KITS_ROOT_VALUE} value"))
} // End of fn kits_root.

/// The folder in `reg query ... /v KitsRoot10` output (`KitsRoot10    REG_SZ    <folder>`).
fn parse_kits_root(output: &str) -> Option<PathBuf> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(KITS_ROOT_VALUE))
        .find_map(|line| line.split_once(REGISTRY_STRING_TYPE))
        .map(|(_, folder)| PathBuf::from(folder.trim()))
} // End of fn parse_kits_root.

/// The `@tauri-apps/cli` section: the version `npm ci` installed.
fn tauri_cli_entry(root: &Path) -> ToolchainEntry {
    let version: Result<String, String> = tauri_cli_version(root);
    let text: String = version.unwrap_or_else(|why| format!("{UNAVAILABLE_PREFIX}{why}"));

    ToolchainEntry {
        heading: "@tauri-apps/cli".to_owned(),
        text,
    }
} // End of fn tauri_cli_entry.

/// The `version` of [`TAURI_CLI_PACKAGE`] (messages name it relative to the workspace, so no
/// path of the build PC enters the record).
fn tauri_cli_version(root: &Path) -> Result<String, String> {
    let manifest: PathBuf = root.join(TAURI_CLI_PACKAGE);
    let text: String = std::fs::read_to_string(&manifest)
        .map_err(|failure| format!("could not read {TAURI_CLI_PACKAGE}: {failure}"))?;

    parse_package_version(&text).ok_or_else(|| format!("{TAURI_CLI_PACKAGE} names no version"))
} // End of fn tauri_cli_version.

/// The `version` field of a `package.json` text.
fn parse_package_version(text: &str) -> Option<String> {
    // The parse error is dropped on purpose: text that is not JSON, like JSON without a
    // version, names no version.
    let package: Value = serde_json::from_str(text).ok()?;

    package
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned)
} // End of fn parse_package_version.

/// The text of `toolchain.txt`: a heading, then one `[heading]` section per entry (LF line
/// ends).
fn format_toolchain(entries: &[ToolchainEntry]) -> String {
    let title: String = format!("{PRODUCT_NAME} {VERSION} release toolchain");
    let underline: String = "=".repeat(title.len());
    let mut text: String = format!(
        "{title}\n{underline}\n\n\
         The tools that built this release, each as it reports itself. ci/tools.toml,\n\
         rust-toolchain.toml and .nvmrc pin them; docs/RELEASE.md describes the release.\n"
    );

    for entry in entries {
        let section: String = format!("\n[{}]\n{}\n", entry.heading, entry.text);

        text.push_str(&section);
    } // End of for entry.

    text
} // End of fn format_toolchain.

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

/// Creates a folder and its parents (an existing one is fine).
fn create_dir(folder: &Path) -> Result<(), XtaskError> {
    std::fs::create_dir_all(folder).map_err(|source| io_error(folder, source))
} // End of fn create_dir.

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
                "licenses/LICENSE-MIT",
                "licenses/LICENSE-APACHE",
                "licenses/THIRD-PARTY-LICENSES-candor-cli.html",
                "licenses/THIRD-PARTY-LICENSES-candor-gui.html",
                "licenses/THIRD-PARTY-LICENSES-candor-elevated.html",
                "licenses/THIRD-PARTY-LICENSES-frontend.txt",
            ])
        );
        assert_eq!(portable_folder_name(), format!("Candor-{VERSION}-portable"));
    }

    #[test]
    fn the_installer_must_install_the_three_executables_and_every_license_file() {
        let expected = expected_installed_files();

        assert_eq!(
            &expected[..3],
            &strings(&["candor-gui.exe", "candor.exe", "candor-elevated.exe"])[..]
        );
        assert_eq!(expected.len(), 3 + license_file_names().len());
        assert!(expected.contains(&r"licenses\LICENSE-APACHE".to_owned()));
        assert!(expected.contains(&r"licenses\THIRD-PARTY-LICENSES-frontend.txt".to_owned()));
    }

    #[test]
    fn installed_files_are_read_from_the_tauri_nsis_script() {
        let nsi = "\u{feff}Target x86-unicode\n\
            !define MAINBINARYNAME \"candor-gui\"\n\
            !define MAINBINARYSRCPATH \"D:/t\\release\\candor-gui.exe\"\n\
            Section Install\n\
            \x20 ; Copy main executable\n\
            \x20 File \"${MAINBINARYSRCPATH}\"\n\
            \x20 ; Copy resources\n\
            \x20   CreateDirectory \"$INSTDIR\\licenses\"\n\
            \x20   File /a \"/oname=licenses/LICENSE-MIT\" \"D:\\w\\gui\\licenses\\LICENSE-MIT\"\n\
            \x20 ; Copy external binaries\n\
            \x20   File /a \"/oname=candor.exe\" \"D:\\w\\gui\\binaries\\candor-x86_64-pc-windows-msvc.exe\"\n\
            \x20 Delete \"$INSTDIR\\candor.exe\"\n";

        assert_eq!(
            installed_files(nsi),
            strings(&["candor-gui.exe", r"licenses\LICENSE-MIT", "candor.exe"])
        );

        let expected = strings(&["candor-gui.exe", "candor.exe", "candor-elevated.exe"]);
        let missing = missing_installed_files(nsi, &expected);

        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("candor-elevated.exe"));
        assert!(missing_installed_files("File \"${MAINBINARYSRCPATH}\"\n", &expected).len() == 3);
    }

    #[test]
    fn installer_script_path_follows_tauri() {
        let script = installer_script_path(Path::new(r"D:\t\release"));
        let arch = tauri_arch(std::env::consts::ARCH);

        assert_eq!(
            script,
            Path::new(r"D:\t\release")
                .join("nsis")
                .join(arch)
                .join("installer.nsi")
        );
        assert_eq!(tauri_arch("x86_64"), "x64");
        assert_eq!(tauri_arch("aarch64"), "arm64");
    }

    #[test]
    fn sidecars_are_staged_under_the_names_tauri_expects() {
        assert_eq!(exe_stem("candor.exe"), "candor");
        assert_eq!(exe_stem("candor"), "candor");
        assert_eq!(
            sidecar_file_name("candor-elevated.exe", "x86_64-pc-windows-msvc"),
            "candor-elevated-x86_64-pc-windows-msvc.exe"
        );

        let rustc = "rustc 1.100.1 (abc 2026-11-01)\r\nbinary: rustc\r\nhost: x86_64-pc-windows-msvc\r\nrelease: 1.100.1\r\n";

        assert_eq!(
            parse_host_triple(rustc).as_deref(),
            Some("x86_64-pc-windows-msvc")
        );
        assert_eq!(parse_host_triple("binary: rustc\nhost: \n"), None);
    }

    #[test]
    fn the_gui_starts_the_cli_by_the_name_the_installer_gives_it() {
        let gui = read_root("crates/candor-gui/src/lib.rs");

        assert!(gui.contains(&format!("pub const CLI_PROGRAM: &str = \"{CLI_EXE}\";")));
        assert!(SIDECAR_EXECUTABLES.contains(&CLI_EXE));
        assert!(SIDECAR_EXECUTABLES.contains(&ELEVATED_EXE));
    }

    #[test]
    fn plain_gui_builds_need_no_staged_files() {
        let config: Value =
            serde_json::from_str(&read_root("crates/candor-gui/tauri.conf.json")).unwrap();
        let ignored = read_root("crates/candor-gui/.gitignore");

        assert!(config["bundle"].get("externalBin").is_none());
        assert!(config["bundle"].get("resources").is_none());
        for line in ["/binaries/", "/licenses/", "/*.cdx.json"] {
            assert!(ignored.lines().any(|entry| entry == line), "{line}");
        }
    }

    #[test]
    fn missing_own_license_files_are_named() {
        let folder = test_folder("xtask-release-licenses");
        std::fs::write(folder.join("LICENSE-MIT"), b"MIT").unwrap();

        let result = require_own_licenses(&folder);
        std::fs::remove_dir_all(&folder).unwrap();

        let error = result.unwrap_err();
        assert!(
            matches!(error, XtaskError::Check { ref violations, .. } if violations.len() == 1 && violations[0].contains("LICENSE-APACHE")),
            "{error:?}"
        );
    }

    #[test]
    fn rustflags_keep_the_flags_already_set_and_add_the_remaps() {
        let encoded = format!("-Dwarnings{ENCODED_FLAG_SEPARATOR}-Cdebuginfo=1");

        assert_eq!(
            base_rustflags(Some(encoded), Some("-Cother".to_owned())),
            strings(&["-Dwarnings", "-Cdebuginfo=1"])
        );
        assert_eq!(
            base_rustflags(None, Some("  -D warnings ".to_owned())),
            strings(&["-D", "warnings"])
        );
        assert!(base_rustflags(Some(String::new()), None).is_empty());
        assert!(base_rustflags(None, None).is_empty());

        let remaps = vec![
            (r"C:\Users\Some One\.cargo".to_owned(), CARGO_HOME_REMAP),
            (r"D:\w\Candor".to_owned(), WORKSPACE_REMAP),
        ];
        let flags = encoded_rustflags(&strings(&["-Dwarnings"]), &remaps);
        let parts: Vec<&str> = flags.split(ENCODED_FLAG_SEPARATOR).collect();

        assert_eq!(
            parts,
            vec![
                "-Dwarnings",
                r"--remap-path-prefix=C:\Users\Some One\.cargo=/cargo",
                r"--remap-path-prefix=D:\w\Candor=/candor",
            ]
        );
        assert_eq!(encoded_rustflags(&[], &[]), "");
    }

    #[test]
    fn cargo_home_falls_back_to_the_user_profile() {
        assert_eq!(
            cargo_home(Some(OsString::from(r"D:\cargo")), None),
            Some(PathBuf::from(r"D:\cargo"))
        );
        assert_eq!(
            cargo_home(Some(OsString::new()), Some(OsString::from(r"C:\Users\x"))),
            Some(PathBuf::from(r"C:\Users\x").join(".cargo"))
        );
        assert_eq!(cargo_home(None, None), None);
    }

    #[test]
    fn epoch_seconds_are_parsed_strictly() {
        assert_eq!(parse_epoch(" 1766188800\n"), Some(1_766_188_800));
        assert_eq!(parse_epoch("-1"), None);
        assert_eq!(parse_epoch("1766188800.5"), None);
        assert_eq!(parse_epoch(""), None);
        assert_eq!(
            time_from_epoch(86_400),
            SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(86_400))
        );
    }

    #[test]
    fn tree_times_are_set_on_files_and_folders() {
        let folder = test_folder("xtask-release-times");
        let inner = folder.join("licenses");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(folder.join("candor.exe"), b"x").unwrap();
        std::fs::write(inner.join("LICENSE-MIT"), b"MIT").unwrap();
        let time = time_from_epoch(1_766_188_800).unwrap();

        let result = set_tree_times(&folder, time);
        let times: Vec<SystemTime> = [
            folder.join("candor.exe"),
            inner.join("LICENSE-MIT"),
            inner.clone(),
            folder.clone(),
        ]
        .iter()
        .map(|path| std::fs::metadata(path).unwrap().modified().unwrap())
        .collect();
        std::fs::remove_dir_all(&folder).unwrap();

        assert!(result.is_ok(), "{result:?}");
        assert!(times.iter().all(|modified| *modified == time), "{times:?}");
    }

    #[test]
    fn license_files_are_own_then_cargo_reports_then_npm() {
        assert_eq!(
            license_file_names(),
            strings(&[
                "LICENSE-MIT",
                "LICENSE-APACHE",
                "THIRD-PARTY-LICENSES-candor-cli.html",
                "THIRD-PARTY-LICENSES-candor-gui.html",
                "THIRD-PARTY-LICENSES-candor-elevated.html",
                "THIRD-PARTY-LICENSES-frontend.txt",
            ])
        );
    }

    #[test]
    fn npm_production_packages_leave_out_the_root_dev_and_links() {
        let lock = serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "candor-gui-frontend", "version": "0.1.0"},
                "node_modules/vue": {"version": "3.5.48", "license": "MIT"},
                "node_modules/@vue/compiler-sfc/node_modules/magic-string": {"version": "0.30.21", "license": "MIT"},
                "node_modules/vite": {"version": "8.4.4", "license": "MIT", "dev": true},
                "node_modules/typescript": {"version": "6.0.3", "license": "Apache-2.0", "devOptional": true},
                "node_modules/@scope/aliased": {"name": "real-name", "version": "1.0.0", "optional": true},
                "node_modules/local": {"resolved": "../local", "link": true}
            }
        });

        let packages = npm_production_packages(&lock).unwrap();
        let names: Vec<(&str, &str, &str)> = packages
            .iter()
            .map(|package| {
                (
                    package.name.as_str(),
                    package.version.as_str(),
                    package.license.as_str(),
                )
            })
            .collect();

        assert_eq!(
            names,
            vec![
                ("magic-string", "0.30.21", "MIT"),
                ("real-name", "1.0.0", "UNKNOWN"),
                ("typescript", "6.0.3", "Apache-2.0"),
                ("vue", "3.5.48", "MIT"),
            ]
        );
        assert!(packages[1].is_optional && !packages[3].is_optional);
        assert_eq!(packages[3].folder, "node_modules/vue");
        assert!(npm_production_packages(&serde_json::json!({"lockfileVersion": 1})).is_err());
    }

    #[test]
    fn license_file_names_are_recognised_in_any_case() {
        for name in [
            "LICENSE",
            "license.md",
            "LICENCE-MIT",
            "COPYING",
            "NOTICE.txt",
        ] {
            assert!(is_license_file_name(name), "{name}");
        }
        for name in ["README.md", "package.json", "dist"] {
            assert!(!is_license_file_name(name), "{name}");
        }
    }

    #[test]
    fn npm_license_sections_read_installed_packages_and_skip_missing_optional_ones() {
        let folder = test_folder("xtask-release-npm");
        let vue = folder.join("node_modules").join("vue");
        std::fs::create_dir_all(&vue).unwrap();
        std::fs::write(vue.join("LICENSE"), b"MIT License\r\nCopyright\r\n").unwrap();
        std::fs::write(vue.join("package.json"), b"{}").unwrap();
        let package = |name: &str, is_optional: bool| NpmPackage {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            license: "MIT".to_owned(),
            folder: format!("node_modules/{name}"),
            is_optional,
        };

        let sections =
            npm_license_sections(&folder, vec![package("vue", false), package("gone", true)]);
        let missing = npm_license_sections(&folder, vec![package("gone", false)]);
        std::fs::remove_dir_all(&folder).unwrap();

        let sections = sections.unwrap();
        assert_eq!(sections.len(), 1);
        assert_eq!(
            sections[0].files,
            vec![("LICENSE".to_owned(), "MIT License\nCopyright\n".to_owned())]
        );
        assert!(matches!(missing, Err(XtaskError::Check { .. })));
    }

    #[test]
    fn npm_license_report_names_each_package_and_its_license_text() {
        let package = NpmPackage {
            name: "vue".to_owned(),
            version: "3.5.48".to_owned(),
            license: "MIT".to_owned(),
            folder: "node_modules/vue".to_owned(),
            is_optional: false,
        };
        let bare = NpmPackage {
            name: "bare".to_owned(),
            ..package.clone()
        };
        let text = format_npm_licenses(&[
            NpmLicenseSection {
                package,
                files: vec![("LICENSE".to_owned(), "MIT text".to_owned())],
            },
            NpmLicenseSection {
                package: bare,
                files: Vec::new(),
            },
        ]);

        assert!(text.contains("\nvue 3.5.48 - MIT\n"));
        assert!(text.contains("\n[LICENSE]\nMIT text\n"));
        assert!(text.contains("ships no license file; it declares the license MIT."));
        assert!(!text.contains('\r'));
    }

    #[test]
    fn only_shipped_packages_keep_their_sbom() {
        let packages = vec![
            ("candor-cli".to_owned(), PathBuf::from(r"D:\w\cli")),
            ("candor-testkit".to_owned(), PathBuf::from(r"D:\w\testkit")),
            ("xtask".to_owned(), PathBuf::from(r"D:\w\xtask")),
        ];

        assert!(is_shipped_sbom(
            &packages,
            Path::new(r"D:\w\cli\candor-cli.cdx.json")
        ));
        assert!(!is_shipped_sbom(
            &packages,
            Path::new(r"D:\w\testkit\candor-testkit.cdx.json")
        ));
        assert!(!is_shipped_sbom(
            &packages,
            Path::new(r"D:\w\xtask\xtask.cdx.json")
        ));
        assert_eq!(
            package_folder(&packages, "xtask"),
            Some(Path::new(r"D:\w\xtask"))
        );
        assert_eq!(package_folder(&packages, "candor-gui"), None);
    }

    #[test]
    fn only_cyclonedx_json_counts_as_an_npm_sbom() {
        assert!(parse_cyclonedx(r#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#).is_ok());
        assert!(parse_cyclonedx(r#"{"spdxVersion":"SPDX-2.3"}"#).is_err());
        assert!(parse_cyclonedx("npm error Unknown command: \"sbom\"").is_err());
    }

    /// An npm SBOM component with its package path.
    fn component(reference: &str, path: &str) -> Value {
        serde_json::json!({
            "bom-ref": reference,
            "properties": [{"name": "cdx:npm:package:path", "value": path}]
        })
    }

    #[test]
    fn the_npm_sbom_keeps_only_production_packages_and_their_edges() {
        let bom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": "app@0.1.0"}},
            "components": [
                component("vue@3.5.48", "node_modules/vue"),
                component("vite@8.4.4", "node_modules/vite"),
                component("magic-string@0.30.21", "node_modules/a/node_modules/magic-string")
            ],
            "dependencies": [
                {"ref": "app@0.1.0", "dependsOn": ["vue@3.5.48", "vite@8.4.4"]},
                {"ref": "vite@8.4.4", "dependsOn": ["vue@3.5.48"]},
                {"ref": "vue@3.5.48", "dependsOn": []}
            ]
        });
        let folders = [
            "node_modules/vue",
            "node_modules/a/node_modules/magic-string",
        ];

        let production = production_sbom(&bom, &folders);

        assert_eq!(production["components"].as_array().unwrap().len(), 2);
        assert_eq!(
            production["dependencies"],
            serde_json::json!([
                {"ref": "app@0.1.0", "dependsOn": ["vue@3.5.48"]},
                {"ref": "vue@3.5.48", "dependsOn": []}
            ])
        );
        assert_eq!(production["bomFormat"], "CycloneDX");

        let package = |folder: &str, is_optional: bool| NpmPackage {
            name: folder.rsplit('/').next().unwrap().to_owned(),
            version: "1.0.0".to_owned(),
            license: "MIT".to_owned(),
            folder: folder.to_owned(),
            is_optional,
        };
        let packages = vec![
            package("node_modules/vue", false),
            package("node_modules/esbuild-other-os", true),
            package("node_modules/csstype", false),
        ];
        let missing = missing_sbom_packages(&production, &packages);

        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("csstype"));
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
    fn portable_folder_is_staged_outside_the_output_folder_and_emptied_first() {
        let target = test_folder("xtask-release-staging");
        let staging = portable_staging_dir(&target);
        let out = default_out_dir(&target);
        let folder_name = portable_folder_name();
        let stale = staging.join(&folder_name).join("stale.txt");
        std::fs::create_dir_all(staging.join(&folder_name)).unwrap();
        std::fs::write(&stale, b"old").unwrap();

        let reset = reset_folder(&staging);
        let is_empty = std::fs::read_dir(&staging).unwrap().next().is_none();
        let zip = out.join(format!("{folder_name}.zip"));
        let step = portable_zip_step(&zip, &staging, &folder_name).unwrap();
        let zip_text = path_text(&zip).unwrap();
        let staging_text = path_text(&staging).unwrap();
        std::fs::remove_dir_all(&target).unwrap();

        assert!(reset.is_ok() && is_empty);
        assert!(!staging.starts_with(&out) && !out.starts_with(&staging));
        assert_eq!(step.args.get(3), Some(&zip_text));
        assert_eq!(step.args.get(5), Some(&staging_text));
        assert_eq!(step.args.get(6), Some(&folder_name));
    } // End of fn portable_folder_is_staged_outside_the_output_folder_and_emptied_first.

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
        let config: Value = serde_json::from_str(&tauri_bundle_config(Some(&signer), &[])).unwrap();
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
        let unsigned = tauri_bundle_config(None, &license_file_names());
        let signed = tauri_bundle_config(Some(&signer), &license_file_names());
        let args = tauri_build_args("tauri.js", &unsigned);

        assert_eq!(
            args,
            strings(&[
                "tauri.js",
                "build",
                "--bundles",
                "nsis",
                "--config",
                unsigned.as_str(),
                "--",
                "--locked"
            ])
        );
        assert!(!unsigned.contains("signCommand"));
        assert!(signed.contains("signCommand"));
    }

    #[test]
    fn tauri_override_adds_the_sidecars_and_the_license_resources() {
        let config: Value =
            serde_json::from_str(&tauri_bundle_config(None, &license_file_names())).unwrap();
        let bundle = &config["bundle"];

        assert_eq!(
            bundle["externalBin"],
            serde_json::json!(["binaries/candor", "binaries/candor-elevated"])
        );
        assert_eq!(
            bundle["resources"]["licenses/LICENSE-MIT"],
            "licenses/LICENSE-MIT"
        );
        assert_eq!(
            bundle["resources"].as_object().unwrap().len(),
            license_file_names().len()
        );
        assert!(bundle.get("windows").is_none());
    }

    #[test]
    fn tauri_skips_sidecar_signing_only_when_this_task_signs() {
        let build = vec![(ENCODED_RUSTFLAGS_VARIABLE.to_owned(), "x".to_owned())];

        assert_eq!(tauri_envs(&build, false), build);

        let signing = tauri_envs(&build, true);
        assert_eq!(signing.len(), 2);
        assert_eq!(
            signing[1],
            (SKIP_SIDECAR_SIGNING_VARIABLE.to_owned(), "true".to_owned())
        );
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

    #[test]
    fn kits_root_is_read_from_reg_query_output() {
        let output = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots\n    \
                      KitsRoot10    REG_SZ    C:\\Program Files (x86)\\Windows Kits\\10\\\n";

        assert_eq!(
            parse_kits_root(output),
            Some(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\"))
        );
        assert_eq!(
            parse_kits_root("ERROR: The system was unable to find it."),
            None
        );
    }

    #[test]
    fn rc_variables_follow_the_embed_resource_order() {
        assert_eq!(
            rc_variable_names(Some("x86_64-pc-windows-msvc")),
            vec![
                "RC_x86_64-pc-windows-msvc".to_owned(),
                "RC_x86_64_pc_windows_msvc".to_owned(),
                "RC".to_owned()
            ]
        );
        assert_eq!(rc_variable_names(None), vec!["RC".to_owned()]);
    }

    #[test]
    fn banners_are_the_first_printed_line() {
        let rc_output = "Microsoft (R) Windows (R) Resource Compiler Version 10.0.10011.16384\n\
                         Copyright (C) Microsoft Corporation.  All rights reserved.";

        assert_eq!(
            banner_text(rc_output),
            "Microsoft (R) Windows (R) Resource Compiler Version 10.0.10011.16384"
        );
        assert_eq!(banner_text(""), "not available: it printed nothing");
    }

    #[test]
    fn a_failed_command_is_recorded_with_its_first_line() {
        let failed = ProbeOutput {
            is_success: false,
            text: "error: no such command: `about`\nhelp: view all commands".to_owned(),
        };
        let passed = ProbeOutput {
            is_success: true,
            text: "cargo-about 0.9.3".to_owned(),
        };

        assert_eq!(
            success_text(failed),
            "not available: it exited with an error (error: no such command: `about`)"
        );
        assert_eq!(success_text(passed), "cargo-about 0.9.3");
    }

    #[test]
    fn a_program_that_cannot_start_is_recorded_not_fatal() {
        let entry = command_entry("missing --version", "candor-no-such-program-xyz", &[]);

        assert_eq!(entry.heading, "missing --version");
        assert!(entry.text.starts_with(UNAVAILABLE_PREFIX), "{}", entry.text);
    }

    #[test]
    fn package_version_comes_from_the_manifest() {
        assert_eq!(
            parse_package_version(r#"{"name":"@tauri-apps/cli","version":"2.9.6"}"#),
            Some("2.9.6".to_owned())
        );
        assert_eq!(parse_package_version(r#"{"name":"x"}"#), None);
        assert_eq!(parse_package_version("not json"), None);
    }

    #[test]
    fn sdk_section_lists_every_version_or_says_why_not() {
        let sdks = WindowsSdks {
            versions: vec!["10.0.26100.0".to_owned(), "10.0.28000.0".to_owned()],
            first_version: "10.0.26100.0".to_owned(),
            first_rc: PathBuf::from(r"C:\Kits\bin\10.0.26100.0\x64\rc.exe"),
        };

        assert_eq!(
            sdk_versions_entry(Ok(&sdks)).text,
            "10.0.26100.0\n10.0.28000.0"
        );
        assert_eq!(
            sdk_versions_entry(Err("no x64 rc.exe")).text,
            "not available: no x64 rc.exe"
        );
    }

    #[test]
    fn toolchain_record_has_one_section_per_entry_with_lf_ends() {
        let entries = vec![
            ToolchainEntry {
                heading: "rustc -vV".to_owned(),
                text: "rustc 1.100.1\nhost: x86_64-pc-windows-msvc".to_owned(),
            },
            ToolchainEntry {
                heading: "npm --version".to_owned(),
                text: "10.9.2".to_owned(),
            },
        ];
        let text = format_toolchain(&entries);
        let title = format!("Candor {VERSION} release toolchain");

        assert!(text.starts_with(&title), "{text}");
        assert!(
            text.ends_with(
                "\n[rustc -vV]\nrustc 1.100.1\nhost: x86_64-pc-windows-msvc\n\n[npm --version]\n10.9.2\n"
            ),
            "{text}"
        );
        assert!(!text.contains('\r'));
    }
}
