//! Structural checks over `cargo metadata`:
//!
//! - dependency direction: `candor-core`, `candor-os` and `candor-fs-parsers` never depend
//!   (directly or transitively, through normal dependencies) on `windows` or `windows-sys`;
//! - unsafe policy: every crate root of every workspace crate except `candor-os-windows` and
//!   `candor-elevated` declares `#![forbid(unsafe_code)]`;
//! - write barrier (part H.2.5): the raw-read modules never name a write access right
//!   (`GENERIC_WRITE`, `FILE_GENERIC_WRITE`, `GENERIC_ALL`);
//! - ignored sources: git ignores no workspace target's source file, so a fresh clone holds
//!   every file the build needs (skipped, not failed, when git cannot answer).
//!
//! It also reads the cargo target folder ([`target_directory`]) for the tasks that write
//! reports there.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::run::{self, XtaskError};

/// The crates that must stay free of OS binding crates.
const OS_NEUTRAL_CRATES: [&str; 3] = ["candor-core", "candor-os", "candor-fs-parsers"];

/// The OS binding crates they must never reach.
const FORBIDDEN_DEPENDENCIES: [&str; 5] = [
    "windows",
    "windows-sys",
    "windows-core",
    "windows-targets",
    "winapi",
];

/// The target Candor ships for; the offline-GUI check reads the graph of this target only.
pub const SHIPPED_TARGET: &str = "x86_64-pc-windows-msvc";

/// What `candor-gui` must never link (rule 9: no updater, no network client, no sockets).
const GUI_FORBIDDEN: [&str; 14] = [
    "tauri-plugin-updater",
    "tauri-plugin-http",
    "reqwest",
    "hyper",
    "h2",
    "ureq",
    "curl",
    "curl-sys",
    "isahc",
    "attohttpc",
    "mio",
    "socket2",
    "tungstenite",
    "tokio-tungstenite",
];

/// The GUI crates `candor-core` must never reach (the core stays a library without a WebView).
const CORE_FORBIDDEN_GUI: [&str; 4] = ["tauri", "tauri-runtime", "wry", "webview2-com"];

/// The crates allowed to contain unsafe code.
const UNSAFE_ALLOWED: [&str; 2] = ["candor-os-windows", "candor-elevated"];

/// The attribute every other crate root must contain.
const FORBID_ATTRIBUTE: &str = "#![forbid(unsafe_code)]";

/// The raw-read modules (workspace-relative): they open volumes, disk images and attached
/// virtual disks, or serve their blocks, and must only ever read.
const RAW_READ_MODULES: [&str; 5] = [
    "crates/candor-os-windows/src/raw_volume.rs",
    "crates/candor-os-windows/src/image_file.rs",
    "crates/candor-os-windows/src/virtual_disk.rs",
    "crates/candor-elevated/src/blocks.rs",
    "crates/candor-elevated/src/mft_serve.rs",
];

/// The access rights, open options and raw access values a raw-read module must never name
/// (`0x40000000` is GENERIC_WRITE and `0x10000000` GENERIC_ALL written as numbers).
const WRITE_ACCESS_NAMES: [&str; 13] = [
    "GENERIC_WRITE",
    "FILE_GENERIC_WRITE",
    "GENERIC_ALL",
    "FILE_WRITE_DATA",
    "FILE_APPEND_DATA",
    "MAXIMUM_ALLOWED",
    "VIRTUAL_DISK_ACCESS_ALL",
    "VIRTUAL_DISK_ACCESS_ATTACH_RW",
    "VIRTUAL_DISK_ACCESS_WRITABLE",
    ".write(true)",
    ".append(true)",
    "0x40000000",
    "0x10000000",
];

/// The virtual disk module and the flag its attach call must keep (a dropped read-only flag
/// attaches the disk writable).
const VIRTUAL_DISK_MODULE: &str = "crates/candor-os-windows/src/virtual_disk.rs";

/// The read-only attach flag [`VIRTUAL_DISK_MODULE`] must name.
const READ_ONLY_ATTACH_FLAG: &str = "ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY";

/// The name of the ignored-sources check, as printed and as listed when skipped.
const IGNORED_SOURCES_CHECK: &str = "ignored sources";

/// The program the ignored-sources check asks.
const GIT_PROGRAM: &str = "git";

/// The most paths one `git check-ignore` call is given, so the command line stays short.
const CHECK_IGNORE_BATCH: usize = 64;

/// `git check-ignore` exit code: at least one path is ignored (they are printed).
const CHECK_IGNORE_SOME_IGNORED: i32 = 0;

/// `git check-ignore` exit code: no path is ignored.
const CHECK_IGNORE_NONE_IGNORED: i32 = 1;

/// Git exit code for a fatal error, such as a folder outside any git work tree.
const GIT_FATAL: i32 = 128;

/// The result of a check that needs a tool the machine may lack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The check ran and found nothing wrong.
    Passed,
    /// The check could not run here; the text names the check and says why.
    Skipped(String),
} // End of enum CheckOutcome.

/// What `git check-ignore` said about a list of paths.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GitAnswer {
    /// The paths git ignores, as git printed them (empty when none is ignored).
    Ignored(Vec<String>),
    /// Git could not answer: it did not start, or the folder is not in a git work tree.
    Unavailable(String),
} // End of enum GitAnswer.

/// Runs `cargo metadata` for every platform and feature and parses it.
pub fn load_metadata() -> Result<Value, XtaskError> {
    let cargo: String = run::cargo();
    let text: String = run::capture(
        &cargo,
        &[
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
        ],
    )?;

    serde_json::from_str(&text).map_err(|error| XtaskError::Metadata(error.to_string()))
} // End of fn load_metadata.

/// The cargo target folder: `target_directory` of `cargo metadata --no-deps`, run from the
/// workspace root, so `CARGO_TARGET_DIR` and the `build.target-dir` of `.cargo/config.toml`
/// are both honoured exactly as the build honours them.
pub fn target_directory() -> Result<PathBuf, XtaskError> {
    let cargo: String = run::cargo();
    let text: String = run::capture(
        &cargo,
        &["metadata", "--format-version", "1", "--no-deps", "--locked"],
    )?;
    let metadata: Value =
        serde_json::from_str(&text).map_err(|error| XtaskError::Metadata(error.to_string()))?;

    target_directory_of(&metadata)
} // End of fn target_directory.

/// Reads `target_directory` from parsed `cargo metadata` output.
fn target_directory_of(metadata: &Value) -> Result<PathBuf, XtaskError> {
    let folder: &str = str_field(metadata, "target_directory")?;

    Ok(PathBuf::from(folder))
} // End of fn target_directory_of.

/// The names of every crate `crate_name` links on the shipped target, from
/// `cargo tree -e normal --target x86_64-pc-windows-msvc`. Unlike `cargo metadata`, which
/// merges each crate's features across every platform, `cargo tree` resolves features for
/// this target only, so it lists what the Windows build really links.
pub fn load_shipped_tree(crate_name: &str) -> Result<BTreeSet<String>, XtaskError> {
    let cargo: String = run::cargo();
    let text: String = run::capture(
        &cargo,
        &[
            "tree",
            "--locked",
            "-p",
            crate_name,
            "-e",
            "normal",
            "--target",
            SHIPPED_TARGET,
            "--prefix",
            "none",
            "--format",
            "{p}",
        ],
    )?;
    let names: BTreeSet<String> = tree_names(&text);

    Ok(names)
} // End of fn load_shipped_tree.

/// The crate names of a `cargo tree --prefix none --format {p}` listing (first word per line).
fn tree_names(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
} // End of fn tree_names.

/// The cargo-tree check of Phase 5: `candor-gui` links no updater plugin and no network
/// client, and `candor-core` reaches no Tauri or WebView crate. Both sets come from
/// [`load_shipped_tree`].
pub fn check_offline_gui(
    gui_reached: &BTreeSet<String>,
    core_reached: &BTreeSet<String>,
) -> Result<(), XtaskError> {
    let mut violations: Vec<String> = forbidden_in("candor-gui", gui_reached, &GUI_FORBIDDEN);
    let core_violations: Vec<String> =
        forbidden_in("candor-core", core_reached, &CORE_FORBIDDEN_GUI);

    violations.extend(core_violations);
    finish("offline GUI", violations)
} // End of fn check_offline_gui.

/// One line per crate of `forbidden` found in `reached`, the crates `crate_name` links.
fn forbidden_in(crate_name: &str, reached: &BTreeSet<String>, forbidden: &[&str]) -> Vec<String> {
    let is_missing = !reached.contains(crate_name);

    if is_missing {
        return vec![format!("{crate_name} is not in the workspace graph")];
    } // End of if is_missing.

    forbidden
        .iter()
        .filter(|name| reached.contains(**name))
        .map(|name| format!("{crate_name} depends on {name}"))
        .collect()
} // End of fn forbidden_in.

/// Fails when an OS-neutral crate reaches an OS binding crate through normal dependencies.
pub fn check_dependency_direction(metadata: &Value) -> Result<(), XtaskError> {
    let names: HashMap<&str, &str> = package_names(metadata)?;
    let edges: HashMap<&str, Vec<&str>> = normal_edges(metadata)?;
    let mut violations: Vec<String> = Vec::new();

    for crate_name in OS_NEUTRAL_CRATES {
        let Some(start) = id_of(&names, crate_name) else {
            violations.push(format!("{crate_name} is not in the workspace graph"));
            continue;
        }; // End of let-else start.
        let reached: BTreeSet<&str> = reachable_names(start, &edges, &names);

        for forbidden in FORBIDDEN_DEPENDENCIES {
            let is_reached = reached.contains(forbidden);

            if is_reached {
                violations.push(format!("{crate_name} depends on {forbidden}"));
            } // End of if is_reached.
        } // End of for forbidden.
    } // End of for crate_name.

    finish("dependency direction", violations)
} // End of fn check_dependency_direction.

/// Fails when a crate root outside the allowed crates lacks `#![forbid(unsafe_code)]`.
pub fn check_forbid_unsafe(metadata: &Value) -> Result<(), XtaskError> {
    let mut violations: Vec<String> = Vec::new();

    for package in workspace_packages(metadata)? {
        let name: &str = str_field(package, "name")?;
        let is_allowed = UNSAFE_ALLOWED.contains(&name);

        if is_allowed {
            continue;
        } // End of if is_allowed.

        for root in crate_roots(package)? {
            let source: String =
                std::fs::read_to_string(&root).map_err(|source| XtaskError::Io {
                    path: root.clone(),
                    source,
                })?;
            let has_forbid = declares_forbid(&source);

            if !has_forbid {
                violations.push(format!(
                    "{name}: {} lacks {FORBID_ATTRIBUTE}",
                    root.display()
                ));
            } // End of if not has_forbid.
        } // End of for root.
    } // End of for package.

    finish("unsafe policy", violations)
} // End of fn check_forbid_unsafe.

/// The write barrier: no raw-read module names a write access right, and every module listed
/// exists (a renamed module must not pass unchecked).
pub fn check_raw_read_access() -> Result<(), XtaskError> {
    let root: PathBuf = run::workspace_root();
    let mut violations: Vec<String> = Vec::new();

    for module in RAW_READ_MODULES {
        violations.extend(module_violations(&root, module));
    } // End of for module.

    finish("raw-read write barrier", violations)
} // End of fn check_raw_read_access.

/// Fails when git ignores the source file of any workspace target (library, binary, test,
/// bench, example or build script): an ignored file is never committed, so a fresh clone
/// cannot build it (the case of `crates/candor-testkit/src/bin/`, once hidden by the
/// repository root's `[Bb]in/` rule). The ignore rules alone decide (`--no-index`), so a
/// force-added file cannot hide a rule that drops its siblings. When git does not start or
/// the workspace is not in a git work tree, the check is skipped, not failed.
pub fn check_sources_not_ignored(metadata: &Value) -> Result<CheckOutcome, XtaskError> {
    let root: &Path = Path::new(str_field(metadata, "workspace_root")?);
    let sources: Vec<String> = target_sources(metadata, root)?;
    let answer: GitAnswer = ignored_paths(GIT_PROGRAM, root, &sources)?;

    match answer {
        GitAnswer::Ignored(ignored) => {
            let violations: Vec<String> = ignored
                .iter()
                .map(|path| format!("{path} is git-ignored, so a fresh clone lacks it"))
                .collect();

            finish(IGNORED_SOURCES_CHECK, violations).map(|()| CheckOutcome::Passed)
        }
        GitAnswer::Unavailable(reason) => {
            println!("    {IGNORED_SOURCES_CHECK}: skipped ({reason})");
            Ok(CheckOutcome::Skipped(format!(
                "{IGNORED_SOURCES_CHECK}: {reason}"
            )))
        }
    } // End of match answer.
} // End of fn check_sources_not_ignored.

/// The source file of every target of every workspace package: relative to `root` with `/`
/// separators when it lies under `root`, else as `cargo metadata` wrote it.
fn target_sources(metadata: &Value, root: &Path) -> Result<Vec<String>, XtaskError> {
    let mut sources: Vec<String> = Vec::new();

    for package in workspace_packages(metadata)? {
        for target in array_field(package, "targets")? {
            let source: &Path = Path::new(str_field(target, "src_path")?);

            sources.push(git_path(source, root));
        } // End of for target.
    } // End of for package.

    Ok(sources)
} // End of fn target_sources.

/// `source` relative to `root`, components joined with `/` (the form git prints), or the
/// whole path when it lies outside `root`.
fn git_path(source: &Path, root: &Path) -> String {
    let relative: Option<&Path> = source.strip_prefix(root).ok();

    match relative {
        Some(relative) => {
            let parts: Vec<Cow<'_, str>> = relative
                .components()
                .map(|component| component.as_os_str().to_string_lossy())
                .collect();

            parts.join("/")
        }
        None => source.to_string_lossy().into_owned(),
    } // End of match relative.
} // End of fn git_path.

/// Asks git which of `paths` (relative to `root`) its ignore rules exclude, in batches of
/// [`CHECK_IGNORE_BATCH`]; the first batch git cannot answer ends the question.
fn ignored_paths(program: &str, root: &Path, paths: &[String]) -> Result<GitAnswer, XtaskError> {
    let mut ignored: Vec<String> = Vec::new();

    for batch in paths.chunks(CHECK_IGNORE_BATCH) {
        let answer: GitAnswer = check_ignore_batch(program, root, batch)?;

        match answer {
            GitAnswer::Ignored(found) => ignored.extend(found),
            GitAnswer::Unavailable(reason) => return Ok(GitAnswer::Unavailable(reason)),
        } // End of match answer.
    } // End of for batch.

    Ok(GitAnswer::Ignored(ignored))
} // End of fn ignored_paths.

/// One `git check-ignore --no-index` call over `batch`, run in `root`.
fn check_ignore_batch(
    program: &str,
    root: &Path,
    batch: &[String],
) -> Result<GitAnswer, XtaskError> {
    let started: std::io::Result<Output> = Command::new(program)
        .args(["check-ignore", "--no-index", "--"])
        .args(batch)
        .current_dir(root)
        .stdin(Stdio::null())
        .output();

    match started {
        Ok(output) => {
            let stdout: String = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr: String = String::from_utf8_lossy(&output.stderr).into_owned();

            answer_of(output.status.code(), &stdout, &stderr)
        }
        Err(error) => Ok(GitAnswer::Unavailable(format!(
            "{program} did not start ({error})"
        ))),
    } // End of match started.
} // End of fn check_ignore_batch.

/// Reads a `git check-ignore` result: exit 0 prints the ignored paths, exit 1 means none is
/// ignored, exit 128 means git could not answer (the first line of its error says why); any
/// other exit is an error.
fn answer_of(code: Option<i32>, stdout: &str, stderr: &str) -> Result<GitAnswer, XtaskError> {
    match code {
        Some(CHECK_IGNORE_SOME_IGNORED) => {
            let ignored: Vec<String> = stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();

            Ok(GitAnswer::Ignored(ignored))
        }
        Some(CHECK_IGNORE_NONE_IGNORED) => Ok(GitAnswer::Ignored(Vec::new())),
        Some(GIT_FATAL) => {
            let reason: &str = stderr
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("git could not answer");

            Ok(GitAnswer::Unavailable(reason.to_owned()))
        }
        _ => Err(XtaskError::StepFailed {
            step: format!("{GIT_PROGRAM} check-ignore"),
            code,
        }),
    } // End of match code.
} // End of fn answer_of.

/// The violations of one raw-read module.
fn module_violations(root: &Path, module: &str) -> Vec<String> {
    match std::fs::read_to_string(root.join(module)) {
        Ok(source) => source_violations(module, &source),
        Err(error) => vec![format!("{module} cannot be read: {error}")],
    } // End of match read_to_string.
} // End of fn module_violations.

/// The write names in `source`, plus a missing read-only attach flag in the virtual disk
/// module.
fn source_violations(module: &str, source: &str) -> Vec<String> {
    let mut violations: Vec<String> = write_access_names_in(source)
        .into_iter()
        .map(|name| format!("{module} names {name}"))
        .collect();
    let lacks_read_only_flag = is_missing_read_only_attach(module, source);

    if lacks_read_only_flag {
        violations.push(format!("{module} does not name {READ_ONLY_ATTACH_FLAG}"));
    } // End of if lacks_read_only_flag.

    violations
} // End of fn source_violations.

/// True when `module` is the virtual disk module and `source` lacks the read-only attach flag.
fn is_missing_read_only_attach(module: &str, source: &str) -> bool {
    module == VIRTUAL_DISK_MODULE && !source.contains(READ_ONLY_ATTACH_FLAG)
} // End of fn is_missing_read_only_attach.

/// The write access names `source` contains, in [`WRITE_ACCESS_NAMES`] order.
fn write_access_names_in(source: &str) -> Vec<&'static str> {
    WRITE_ACCESS_NAMES
        .into_iter()
        .filter(|name| source.contains(name))
        .collect()
} // End of fn write_access_names_in.

/// True when a line of `source` is the forbid attribute itself (a commented-out attribute or
/// one inside a string does not count).
fn declares_forbid(source: &str) -> bool {
    source
        .lines()
        .any(|line| line.trim_start().starts_with(FORBID_ATTRIBUTE))
} // End of fn declares_forbid.

/// Turns a violation list into the check's result.
fn finish(check: &'static str, violations: Vec<String>) -> Result<(), XtaskError> {
    let has_violations = !violations.is_empty();

    if has_violations {
        return Err(XtaskError::Check { check, violations });
    } // End of if has_violations.

    println!("    {check}: ok");
    Ok(())
} // End of fn finish.

/// Reads a string field of a JSON object.
fn str_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, XtaskError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| XtaskError::Metadata(format!("missing string field {field:?}")))
} // End of fn str_field.

/// Reads an array field of a JSON object.
fn array_field<'a>(value: &'a Value, field: &str) -> Result<&'a Vec<Value>, XtaskError> {
    value
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| XtaskError::Metadata(format!("missing array field {field:?}")))
} // End of fn array_field.

/// Package id to package name, for every package in the graph.
fn package_names(metadata: &Value) -> Result<HashMap<&str, &str>, XtaskError> {
    let mut names: HashMap<&str, &str> = HashMap::new();

    for package in array_field(metadata, "packages")? {
        let id: &str = str_field(package, "id")?;
        let name: &str = str_field(package, "name")?;

        names.insert(id, name);
    } // End of for package.

    Ok(names)
} // End of fn package_names.

/// The id of the package called `name`.
fn id_of<'a>(names: &HashMap<&'a str, &str>, name: &str) -> Option<&'a str> {
    names
        .iter()
        .find(|(_, package_name)| **package_name == name)
        .map(|(id, _)| *id)
} // End of fn id_of.

/// Package id to the ids it depends on through normal (not dev, not build) dependencies.
fn normal_edges(metadata: &Value) -> Result<HashMap<&str, Vec<&str>>, XtaskError> {
    let resolve: &Value = metadata
        .get("resolve")
        .ok_or_else(|| XtaskError::Metadata("missing resolve graph".to_owned()))?;
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();

    for node in array_field(resolve, "nodes")? {
        let id: &str = str_field(node, "id")?;
        let mut targets: Vec<&str> = Vec::new();

        for dependency in array_field(node, "deps")? {
            let is_normal = is_normal_dependency(dependency)?;

            if is_normal {
                targets.push(str_field(dependency, "pkg")?);
            } // End of if is_normal.
        } // End of for dependency.

        edges.insert(id, targets);
    } // End of for node.

    Ok(edges)
} // End of fn normal_edges.

/// True when any of the dependency's kinds is a normal dependency (kind `null`).
fn is_normal_dependency(dependency: &Value) -> Result<bool, XtaskError> {
    let kinds: &Vec<Value> = array_field(dependency, "dep_kinds")?;
    let is_normal = kinds
        .iter()
        .any(|kind| kind.get("kind").is_none_or(Value::is_null));

    Ok(is_normal)
} // End of fn is_normal_dependency.

/// The names of every package reachable from `start`.
fn reachable_names<'a>(
    start: &'a str,
    edges: &HashMap<&'a str, Vec<&'a str>>,
    names: &HashMap<&'a str, &'a str>,
) -> BTreeSet<&'a str> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&str> = VecDeque::from([start]);

    while let Some(id) = queue.pop_front() {
        let is_new = seen.insert(id);

        if is_new {
            let next: &[&str] = edges.get(id).map_or(&[], Vec::as_slice);

            queue.extend(next.iter().copied());
        } // End of if is_new.
    } // End of while let id.

    seen.iter()
        .filter_map(|id| names.get(id).copied())
        .collect()
} // End of fn reachable_names.

/// The workspace member packages.
fn workspace_packages(metadata: &Value) -> Result<Vec<&Value>, XtaskError> {
    let members: BTreeSet<&str> = array_field(metadata, "workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut packages: Vec<&Value> = Vec::new();

    for package in array_field(metadata, "packages")? {
        let id: &str = str_field(package, "id")?;
        let is_member = members.contains(id);

        if is_member {
            packages.push(package);
        } // End of if is_member.
    } // End of for package.

    Ok(packages)
} // End of fn workspace_packages.

/// The source roots of every target of a package except build scripts.
fn crate_roots(package: &Value) -> Result<Vec<PathBuf>, XtaskError> {
    let mut roots: Vec<PathBuf> = Vec::new();

    for target in array_field(package, "targets")? {
        let kinds: &Vec<Value> = array_field(target, "kind")?;
        let is_build_script = kinds
            .iter()
            .any(|kind| kind.as_str() == Some("custom-build"));

        if !is_build_script {
            roots.push(PathBuf::from(str_field(target, "src_path")?));
        } // End of if not is_build_script.
    } // End of for target.

    Ok(roots)
} // End of fn crate_roots.

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn graph(core_deps: Value) -> Value {
        json!({
            "packages": [
                {"id": "core", "name": "candor-core"},
                {"id": "os", "name": "candor-os"},
                {"id": "parsers", "name": "candor-fs-parsers"},
                {"id": "win", "name": "windows"},
                {"id": "kit", "name": "candor-testkit"}
            ],
            "resolve": {"nodes": [
                {"id": "core", "deps": core_deps},
                {"id": "os", "deps": []},
                {"id": "parsers", "deps": []},
                {"id": "kit", "deps": [{"pkg": "win", "dep_kinds": [{"kind": null}]}]},
                {"id": "win", "deps": []}
            ]}
        })
    } // End of fn graph.

    fn names(listing: &str) -> BTreeSet<String> {
        tree_names(listing)
    } // End of fn names.

    #[test]
    fn the_gui_may_link_tauri_but_never_the_updater() {
        let core = names("candor-core v0.1.0 (C:\\x)\nserde v1.0.0\n");
        let tauri_only = names("candor-gui v0.1.0 (C:\\x)\ntauri v2.13.1\nserde v1.0.0 (*)\n");
        let with_updater = names("candor-gui v0.1.0\ntauri v2.13.1\ntauri-plugin-updater v2.0.0\n");

        assert!(check_offline_gui(&tauri_only, &core).is_ok());

        let error = check_offline_gui(&with_updater, &core).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("candor-gui depends on tauri-plugin-updater")
        );
    } // End of fn the_gui_may_link_tauri_but_never_the_updater.

    #[test]
    fn the_core_must_not_reach_a_webview_and_a_missing_crate_fails() {
        let gui = names("candor-gui v0.1.0\n");
        let core_with_wry = names("candor-core v0.1.0\nwry v0.50.0\n");
        let empty = BTreeSet::new();

        let wry_error = check_offline_gui(&gui, &core_with_wry)
            .unwrap_err()
            .to_string();
        let missing_error = check_offline_gui(&empty, &core_with_wry)
            .unwrap_err()
            .to_string();

        assert!(wry_error.contains("candor-core depends on wry"));
        assert!(missing_error.contains("candor-gui is not in the workspace graph"));
    } // End of fn the_core_must_not_reach_a_webview_and_a_missing_crate_fails.

    #[test]
    fn tree_names_take_the_first_word_of_each_line() {
        let listing = names("mio v1.0.0\n\nsocket2 v0.5.0 (*)\nserde_derive v1.0.0 (proc-macro)\n");

        assert_eq!(
            listing.into_iter().collect::<Vec<String>>(),
            vec!["mio", "serde_derive", "socket2"]
        );
    } // End of fn tree_names_take_the_first_word_of_each_line.

    #[test]
    fn dev_dependencies_do_not_count() {
        let metadata = graph(json!([{"pkg": "kit", "dep_kinds": [{"kind": "dev"}]}]));

        assert!(check_dependency_direction(&metadata).is_ok());
    } // End of fn dev_dependencies_do_not_count.

    #[test]
    fn transitive_normal_dependency_on_windows_fails() {
        let metadata = graph(json!([{"pkg": "kit", "dep_kinds": [{"kind": null}]}]));

        let error = check_dependency_direction(&metadata).unwrap_err();

        assert!(error.to_string().contains("candor-core depends on windows"));
    } // End of fn transitive_normal_dependency_on_windows_fails.

    #[test]
    fn a_commented_out_forbid_attribute_does_not_count() {
        assert!(declares_forbid("//! Crate.\n\n#![forbid(unsafe_code)]\n"));
        assert!(!declares_forbid(
            "// #![forbid(unsafe_code)]\nfn main() {}\n"
        ));
        assert!(!declares_forbid(
            "const S: &str = \"x #![forbid(unsafe_code)]\";\n"
        ));
    } // End of fn a_commented_out_forbid_attribute_does_not_count.

    #[test]
    fn the_write_barrier_catches_a_planted_write_right() {
        let planted = "let access = GENERIC_READ.0 | GENERIC_WRITE.0;";
        let planted_all = "CreateFileW(path, GENERIC_ALL.0, share, None, OPEN_EXISTING)";
        let planted_file = "FILE_GENERIC_WRITE";

        assert_eq!(write_access_names_in(planted), vec!["GENERIC_WRITE"]);
        assert_eq!(write_access_names_in(planted_all), vec!["GENERIC_ALL"]);
        assert_eq!(
            write_access_names_in(planted_file),
            vec!["GENERIC_WRITE", "FILE_GENERIC_WRITE"]
        );
    } // End of fn the_write_barrier_catches_a_planted_write_right.

    #[test]
    fn the_write_barrier_catches_every_other_planted_write() {
        let planted: [(&str, &str); 10] = [
            ("let access = FILE_WRITE_DATA.0;", "FILE_WRITE_DATA"),
            ("let access = FILE_APPEND_DATA.0;", "FILE_APPEND_DATA"),
            ("let access = MAXIMUM_ALLOWED;", "MAXIMUM_ALLOWED"),
            (
                "let mask = VIRTUAL_DISK_ACCESS_ALL;",
                "VIRTUAL_DISK_ACCESS_ALL",
            ),
            (
                "let mask = VIRTUAL_DISK_ACCESS_ATTACH_RW;",
                "VIRTUAL_DISK_ACCESS_ATTACH_RW",
            ),
            (
                "let mask = VIRTUAL_DISK_ACCESS_WRITABLE;",
                "VIRTUAL_DISK_ACCESS_WRITABLE",
            ),
            ("OpenOptions::new().read(true).write(true)", ".write(true)"),
            ("OpenOptions::new().append(true)", ".append(true)"),
            ("CreateFileW(path, 0x40000000, 0, None, 3)", "0x40000000"),
            ("CreateFileW(path, 0x10000000, 0, None, 3)", "0x10000000"),
        ];

        for (source, name) in planted {
            assert_eq!(write_access_names_in(source), vec![name], "{source}");
        }
    } // End of fn the_write_barrier_catches_every_other_planted_write.

    #[test]
    fn a_virtual_disk_module_without_the_read_only_flag_is_flagged() {
        let writable = "AttachVirtualDisk(handle, None, ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER)";
        let read_only =
            "ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY | ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER";

        assert_eq!(source_violations(VIRTUAL_DISK_MODULE, writable).len(), 1);
        assert!(source_violations(VIRTUAL_DISK_MODULE, read_only).is_empty());
        assert!(source_violations("crates/candor-elevated/src/blocks.rs", writable).is_empty());
    } // End of fn a_virtual_disk_module_without_the_read_only_flag_is_flagged.

    #[test]
    fn the_write_barrier_passes_read_only_code_and_flags_a_missing_module() {
        let read_only = "CreateFileW(path, GENERIC_READ.0, FILE_SHARE_READ, None, OPEN_EXISTING)";
        let root: PathBuf = run::workspace_root();

        assert!(write_access_names_in(read_only).is_empty());
        assert_eq!(
            module_violations(&root, "crates/missing/src/raw.rs").len(),
            1
        );
    } // End of fn the_write_barrier_passes_read_only_code_and_flags_a_missing_module.

    #[test]
    fn the_real_raw_read_modules_pass_the_write_barrier() {
        assert!(check_raw_read_access().is_ok());
    } // End of fn the_real_raw_read_modules_pass_the_write_barrier.

    #[test]
    fn the_target_directory_is_read_from_the_metadata() {
        let metadata = json!({"target_directory": "D:/example/target"});

        assert_eq!(
            target_directory_of(&metadata).unwrap(),
            PathBuf::from("D:/example/target")
        );
        assert!(target_directory_of(&json!({})).is_err());
    } // End of fn the_target_directory_is_read_from_the_metadata.

    #[test]
    fn target_sources_cover_every_member_target_relative_to_the_root() {
        let root: PathBuf = PathBuf::from("work");
        let child: PathBuf = root.join("crates").join("kit").join("src").join("bin");
        let child_source: PathBuf = child.join("child.rs");
        let outside: PathBuf = PathBuf::from("elsewhere").join("lib.rs");
        let metadata = json!({
            "workspace_members": ["kit"],
            "packages": [
                {"id": "kit", "name": "kit", "targets": [
                    {"kind": ["bin"], "src_path": child_source.to_string_lossy()},
                    {"kind": ["lib"], "src_path": outside.to_string_lossy()}
                ]},
                {"id": "dep", "name": "dep", "targets": [
                    {"kind": ["lib"], "src_path": "dep.rs"}
                ]}
            ]
        });

        let sources: Vec<String> = target_sources(&metadata, &root).unwrap();

        assert_eq!(
            sources,
            vec![
                "crates/kit/src/bin/child.rs".to_owned(),
                outside.to_string_lossy().into_owned()
            ]
        );
    } // End of fn target_sources_cover_every_member_target_relative_to_the_root.

    #[test]
    fn check_ignore_exit_codes_are_read() {
        let some = answer_of(Some(0), "target/a.rs\n\ntarget/b.rs\n", "").unwrap();
        let none = answer_of(Some(1), "", "").unwrap();
        let fatal = answer_of(Some(128), "", "\nfatal: not a git repository\n").unwrap();
        let fatal_silent = answer_of(Some(128), "", "").unwrap();

        assert_eq!(
            some,
            GitAnswer::Ignored(vec!["target/a.rs".to_owned(), "target/b.rs".to_owned()])
        );
        assert_eq!(none, GitAnswer::Ignored(Vec::new()));
        assert_eq!(
            fatal,
            GitAnswer::Unavailable("fatal: not a git repository".to_owned())
        );
        assert!(matches!(fatal_silent, GitAnswer::Unavailable(_)));
        assert!(matches!(
            answer_of(Some(2), "", ""),
            Err(XtaskError::StepFailed { code: Some(2), .. })
        ));
        assert!(answer_of(None, "", "").is_err());
    } // End of fn check_ignore_exit_codes_are_read.

    #[test]
    fn a_missing_git_is_a_skip_not_a_failure() {
        let root: PathBuf = run::workspace_root();
        let paths: Vec<String> = vec!["xtask/src/main.rs".to_owned()];

        let answer = ignored_paths("candor-no-such-git-program", &root, &paths).unwrap();

        assert!(matches!(answer, GitAnswer::Unavailable(_)));
    } // End of fn a_missing_git_is_a_skip_not_a_failure.

    #[test]
    fn git_reports_a_planted_ignored_source_and_keeps_the_test_child() {
        let root: PathBuf = run::workspace_root();
        let paths: Vec<String> = vec![
            "crates/candor-testkit/src/bin/candor-test-child.rs".to_owned(),
            "xtask/src/main.rs".to_owned(),
            "target/planted.rs".to_owned(),
        ];

        let answer = ignored_paths(GIT_PROGRAM, &root, &paths).unwrap();

        // A machine without git, or a source copy outside git, cannot answer: that is a skip.
        if let GitAnswer::Ignored(ignored) = answer {
            assert_eq!(ignored, vec!["target/planted.rs".to_owned()]);
        } // End of if let git answered.
    } // End of fn git_reports_a_planted_ignored_source_and_keeps_the_test_child.

    #[test]
    fn batches_are_joined_into_one_answer() {
        let root: PathBuf = run::workspace_root();
        let mut paths: Vec<String> = (0..CHECK_IGNORE_BATCH)
            .map(|index| format!("xtask/src/kept_{index}.rs"))
            .collect();

        paths.push("target/planted_last.rs".to_owned());

        let answer = ignored_paths(GIT_PROGRAM, &root, &paths).unwrap();

        if let GitAnswer::Ignored(ignored) = answer {
            assert_eq!(ignored, vec!["target/planted_last.rs".to_owned()]);
        } // End of if let git answered.
    } // End of fn batches_are_joined_into_one_answer.
} // End of mod tests.
