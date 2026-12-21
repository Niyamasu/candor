# Releasing Candor

How to set up a Windows PC, build every Candor variant, sign it, verify it and hand it over
(PLAN.md "Distribution, signing and security software" and the `release` job in "Continuous
integration"). Everything here runs on Windows. Candor itself never uses the network and has no
updater; the build tools download what they need (crates, npm packages, the NSIS tool set).

This page is the one list of tools and versions. README, getting started, CONTRIBUTING and the
scripts point here; the versions themselves live in `ci/tools.toml`, `rust-toolchain.toml` and
`.nvmrc`, which the setup script and CI read.

## Reproduce from a fresh PC

From a fresh Windows 10 or 11 PC to a release folder, as a standard user:

1. Clone the repository. Candor is the `Candor` folder of the repository (the git root is its
   parent); run every command below from `<clone>\Candor`.
2. Check the PC against the pins (changes nothing):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Install-Prerequisites.ps1
   ```

3. Install what is missing. `-Install` installs only what needs no administrator rights
   (rustup, the pinned toolchain, the cargo tools) and asks before each step; for the rest it
   prints the `winget` command for you to run (Visual Studio Build Tools with the Windows SDK,
   Node.js, the WebView2 runtime, Docker Desktop). Run the check again until it ends with
   "0 required item(s) not OK".

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Install-Prerequisites.ps1 -Install
   ```

4. Choose the build output folder: see "Build output folder" below (needed when the PC has no
   `D:` drive).
5. Set `CANDOR_TEST_ROOT` to a folder on a drive other than the system drive, for this session or
   for your user (example path):

   ```powershell
   [Environment]::SetEnvironmentVariable('CANDOR_TEST_ROOT', 'E:\CandorTestRoot', 'User')
   ```

   On a PC with only `C:`, attach a VHDX as a second drive; a `subst` drive of `C:` is refused.
   Once, in a terminal opened with "Run as administrator" (you run it; the scripts never
   elevate), start `diskpart` and type (example file, size and letter):

   ```text
   create vdisk file="C:\CandorTest.vhdx" maximum=4096 type=expandable
   attach vdisk
   create partition primary
   format fs=ntfs quick label=CandorTest
   assign letter=T
   exit
   ```

   Then create `T:\CandorTestRoot` and set `CANDOR_TEST_ROOT` to it as above. Windows does not
   attach the VHDX again after a restart: after every reboot, run
   `Mount-DiskImage -ImagePath C:\CandorTest.vhdx` in an administrator terminal before
   `Release.ps1`, or the gates' temp-tree tests fail. The PowerShell route (`New-VHD`,
   `Initialize-Disk`, `New-Partition`, `Format-Volume`), a lost drive letter and removal are in
   [getting-started.md](getting-started.md), "A test drive on a PC with only `C:`".
6. Build the release (see "One-command release"):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Release.ps1 -Version 0.1.0
   ```

7. Check the result (read-only):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Release.ps1 -ReleaseDir <output folder>
   ```

`-ExecutionPolicy Bypass` applies to that one PowerShell process: the Windows client default
policy (Restricted) blocks unsigned scripts. In a shell where scripts already run,
`Set-ExecutionPolicy -Scope Process Bypass` followed by `.\scripts\Release.ps1 ...` does the same.

## Tools

Keep this table equal to `ci/tools.toml`. `cargo xtask release` checks for the build tools
first and names every missing one; it installs nothing. The last column is the id to pass to
`Install-Prerequisites.ps1 -Only`.

| Tool | Version (pinned in) | Used for | Install | Id |
|---|---|---|---|---|
| rustup | `1.28.0` or newer (a bare `rustup toolchain install` reads `rust-toolchain.toml` from 1.28.0 on), host `x86_64-pc-windows-msvc` (`ci/tools.toml [rust]`) | installs the toolchain | `winget install --id Rustlang.Rustup --exact --scope user --override "-y --default-toolchain none --default-host x86_64-pc-windows-msvc"`; an older rustup: `rustup self update`; a wrong host: `rustup set default-host x86_64-pc-windows-msvc` | `rustup`, `rust-host` |
| Rust toolchain | `1.100.1` with `rustfmt`, `clippy`, `llvm-tools-preview`, target `x86_64-pc-windows-msvc` (`rust-toolchain.toml`) | every build; every cargo step uses `--locked` | `rustup toolchain install` in the Candor folder | `rust-toolchain` |
| Visual Studio Build Tools | 2022 or later, workload `Microsoft.VisualStudio.Workload.VCTools` and component `Microsoft.VisualStudio.Component.VC.Tools.x86.x64` (`[msvc]`) | the MSVC linker | `winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 --add Microsoft.VisualStudio.Component.Windows11SDK.26100"` (administrator) | `msvc` |
| Windows SDK | `10.0.26100.0` or newer, component `Microsoft.VisualStudio.Component.Windows11SDK.26100` (`[msvc]`) | `rc.exe` for the embedded manifests (`crates/candor-cli/build.rs`, `crates/candor-elevated/build.rs`) and `signtool.exe` | the same command | `windows-sdk` |
| `signtool.exe` | from the Windows SDK: `C:\Program Files (x86)\Windows Kits\10\bin\<SDK version>\x64\signtool.exe` | signing and `signtool verify /pa`, only when signing | comes with the SDK; set `CANDOR_SIGNTOOL` to its path when it is not on the PATH | `signtool` (optional) |
| Node.js | `22.22.2` (`.nvmrc`, `[node]`) | the frontend and the Tauri CLI | `winget install --id OpenJS.NodeJS.LTS --exact --version 22.22.2` (administrator) or `nvm install 22.22.2` | `node` |
| npm | `10.9.2` or newer, ships with Node.js (`[node] npm-minimum`) | `npm ci` from `crates/candor-gui/frontend/package-lock.json`; the Tauri CLI is its `@tauri-apps/cli` devDependency | with Node.js | `npm` |
| cargo-nextest | `0.9.154` (`[cargo-tools]`) | the tests of `cargo xtask ci` | `cargo install --locked cargo-nextest --version 0.9.154` | `cargo-nextest` |
| cargo-deny | `0.22.3` | the dependency policy of `cargo xtask ci` | `cargo install --locked cargo-deny --version 0.22.3` | `cargo-deny` |
| cargo-about | `0.9.3` | the license reports (`about.toml`, `about.hbs`; runs `--frozen` after `cargo fetch --locked`) | `cargo install --locked cargo-about --version 0.9.3` | `cargo-about` |
| cargo-cyclonedx | `0.5.10` | the SBOMs | `cargo install --locked cargo-cyclonedx --version 0.5.10` | `cargo-cyclonedx` |
| WebView2 runtime | Evergreen (`[webview2]`) | running the GUI from source or from the portable zip | `winget install --id Microsoft.EdgeWebView2Runtime --exact` (may ask for administrator rights) | `webview2` |
| NSIS | `3.13` with the `nsis_tauri_utils` `0.6.1` plug-in (`[nsis]`) | the installer | none: fetched by `@tauri-apps/cli` 2.13.1 on the first installer build (see "NSIS") | `nsis` (optional) |
| Docker Desktop | Linux containers on WSL2; image `rust:1.100.1-bookworm`, `nightly-2026-12-15`, cargo-fuzz `0.13.2` (`[docker]`, `[fuzz]`) | `cargo xtask fuzz` only | `winget install --id Docker.DockerDesktop --exact` (administrator) | `docker` (optional) |
| `tar.exe`, `certutil.exe` | built into Windows | the zip and the hashes; taken from `%SystemRoot%\System32`, so Git Bash's `tar` is never used | none | none |
| 7-Zip | any | optional: `Test-Release.ps1` lists the installer's files with it | none | none |

How the Node.js pin is enforced: `scripts\Release.ps1` stops before it changes anything when the
setup script reports Node.js (or another pinned tool) not OK (see "One-command release"); the
frontend `package.json` declares `engines` (`node >=22.22.2`, `npm >=10.9.2`); `.nvmrc` names the
version for nvm and for the CI `NodeTool` step, which installs exactly that version. There is no
`.npmrc` with `engine-strict=true`: the repository-root `.gitignore` ignores every `.npmrc` (a
guard against committed registry credentials) and the secrets guard blocks the name, so such a
file could never be committed, and on a PC with an older Node.js it would make `npm ci` fail
outright. A plain `npm ci` on Node.js older than 22.22.2 therefore still runs, with `EBADENGINE`
warnings (two packages of the lock need 22.22.2).

The root `engines` entry of `package-lock.json` still reads `node >=22.13.0`: npm rewrites it
from `package.json` only when the lock is regenerated. After Node.js 22.22.2 is installed on the
development PC, run `npm install --package-lock-only` in `crates/candor-gui/frontend` and commit
the lock (a maintainer step, not done yet).

### The setup script

`scripts/Install-Prerequisites.ps1` prints one line per item: `OK`, `MISSING`, `WRONG VERSION`
or `WRONG SETTING`, each not-OK line followed by the command that fixes it. Optional items never
change the exit code (0 when every required item is OK, 1 otherwise).

| Switch | Effect |
|---|---|
| (none) | Check only: nothing is installed, downloaded or changed. |
| `-Install` | Install the missing or wrong-version items that need no administrator rights: rustup (winget, `--scope user`, no default toolchain, MSVC host), `rustup self update` for a rustup older than 1.28.0, `rustup toolchain install`, `cargo install --locked <tool> --version <version>`. Asks before each one. |
| `-Yes` | With `-Install`: do not ask (CI). |
| `-Only <ids>` | Check only these ids, for example `-Only cargo-nextest,cargo-deny -Install -Yes` (what a CI job runs). |
| `-WhatIf` | With `-Install`: show what would run. |

It never elevates. Visual Studio, the SDK, Node.js, WebView2, Docker and every persistent setting
(`CANDOR_TEST_ROOT`, `CARGO_TARGET_DIR`, the rustup default host) are only printed for you to run.

### Version checks outside the setup script

- `cargo xtask ci` names a missing cargo-nextest or cargo-deny with the exact pinned install
  command, for example `cargo install cargo-nextest --locked --version 0.9.154`, read from
  `ci/tools.toml [cargo-tools]`.
- `.config/nextest.toml` sets `nextest-version = "0.9.154"`, so an older cargo-nextest refuses
  to run the tests. Change it together with the `[cargo-tools]` pin.
- In a CI build (`CI=true`, or `TF_BUILD` from Azure Pipelines) the structural check "ignored
  sources" must run: when it cannot (no git on the PATH, or not a git checkout) `cargo xtask ci`
  fails instead of skipping it. On a developer PC it is skipped with a note.
- `cargo xtask fuzz` installs cargo-fuzz inside its container with the dated nightly of
  `ci/tools.toml [fuzz]`: `rustup toolchain install nightly-2026-12-15 --profile minimal`, then
  `cargo +nightly-2026-12-15 install cargo-fuzz --locked --version 0.13.2` unless that version
  is already in the cache volume.

### NSIS

The Tauri CLI (`@tauri-apps/cli` 2.13.1, pinned in `package-lock.json`) downloads NSIS the first
time it builds an installer, so the first installer build on a PC needs the network:

| Item | Value (`ci/tools.toml [nsis]`) |
|---|---|
| NSIS | 3.13, `https://github.com/tauri-apps/binary-releases/releases/download/nsis-3.13/nsis-3.13.zip`, SHA-1 `DB14F8AF2EA346B786C6AE19343F61AAF5E09B8E` |
| Plug-in | `nsis_tauri_utils` 0.6.1, `https://github.com/tauri-apps/nsis-tauri-utils/releases/download/nsis_tauri_utils-v0.6.1/nsis_tauri_utils.zip` |
| Where it goes | `%LOCALAPPDATA%\tauri\NSIS-3.13` and `%LOCALAPPDATA%\tauri\NSIS-plugins\nsis_tauri_utils-0.6.1` |

Offline seeding: copy those two folders from a PC where an installer was already built into the
same place under the build account's `%LOCALAPPDATA%\tauri`. This was not tried on a PC without
the network (unverified); whether an offline release path is wanted is under "Needs your
decision".

### WebView2

The GUI needs the WebView2 runtime. The installer downloads Microsoft's bootstrapper when the
runtime is missing (`downloadBootstrapper` in `crates/candor-gui/tauri.conf.json`); the portable
zip and `cargo run -p candor-gui` need it installed already (Windows 11 ships it). An offline
installer that carries the runtime is not built (see "Needs your decision").

## Build output folder

`.cargo/config.toml` holds `target-dir = "D:/Rust/target/candor"`: the build output of the PC
Candor was written on, on its `D:` drive, outside the repository. It is committed on purpose. On
a PC without that drive every cargo command fails until you choose another folder, in either way:

- set `CARGO_TARGET_DIR`, which overrides the line and leaves the tree clean (example path):

  ```powershell
  [Environment]::SetEnvironmentVariable('CARGO_TARGET_DIR', 'E:\cargo-target\candor', 'User')
  ```

- or change that one line, for example to `target-dir = "target"` (cargo's default, inside the
  folder). The tree is then dirty, and `Release.ps1` warns that a published release should come
  from a clean commit.

The setup script's `target-dir` check reports `WRONG SETTING` with both fixes when the pinned
drive is missing or `CARGO_TARGET_DIR` is not an absolute path. CI sets `CARGO_TARGET_DIR` to the
pipeline workspace.

## What a release contains

`cargo xtask release [--out DIR]` writes into a new or empty folder (default
`<cargo target dir>\candor-release-<version>`; a folder that already holds files is refused, and
nothing is deleted):

| File | What it is |
|---|---|
| `Candor_<version>_x64-setup.exe` | NSIS installer, current-user mode, no admin prompt. It installs `candor-gui.exe`, `candor.exe`, `candor-elevated.exe` and `licenses\` into `%LOCALAPPDATA%\Candor` (the generated `installer.nsi`, `$LOCALAPPDATA\${PRODUCTNAME}`). If WebView2 is missing, it downloads Microsoft's bootstrapper at install time. |
| `Candor-<version>-portable.zip` | One folder, `Candor-<version>-portable\`, holding `candor.exe`, `candor-gui.exe`, `candor-elevated.exe`, `portable.marker` and `licenses\`. Needs WebView2 already installed. |
| `toolchain.txt` | What built this release, each tool as it reports itself: `rustc -vV`, `cargo -V`, the `link.exe` and `rc.exe` banners, the Windows SDK versions, `node` and `npm`, `@tauri-apps/cli` and the cargo tools. A tool that could not be read is recorded as such, never guessed. |
| `licenses\` | `LICENSE-MIT` and `LICENSE-APACHE` (Candor's own license), `THIRD-PARTY-LICENSES-candor-cli.html`, `THIRD-PARTY-LICENSES-candor-gui.html`, `THIRD-PARTY-LICENSES-candor-elevated.html` (cargo-about, every crate built into that executable, with full texts) and `THIRD-PARTY-LICENSES-frontend.txt` (the frontend's production npm packages). |
| `sbom\` | CycloneDX JSON SBOMs: `candor-cli.cdx.json`, `candor-gui.cdx.json`, `candor-elevated.cdx.json` (`cargo cyclonedx`, shipped packages only) and `candor-gui-frontend.cdx.json` (`npm sbom`, kept to the lock file's production packages). |
| `SHA256SUMS.txt` | SHA-256 of the installer, the zip, `toolchain.txt` and every file in `licenses\` and `sbom\`, in the `sha256sum` format. |

The unzipped portable folder is not left in the output folder: only the files above are
written there, and all of them are published.

Every executable carries full VERSIONINFO. `LegalCopyright` reads "Copyright (c) 2026 Matheus
LLima. Licensed under MIT OR Apache-2.0." in all three: from `crates/candor-cli/resources/candor.rc`
for `candor.exe`, `crates/candor-elevated/build.rs` for `candor-elevated.exe`, and from `copyright`
in `crates/candor-gui/tauri.conf.json` for `candor-gui.exe`. `Test-Release.ps1` fails a release
whose executable lacks one of the VERSIONINFO strings.

The installed folder and the portable folder hold the same three executables: `candor-gui.exe`
starts `candor.exe` from its own folder for scheduled tasks, and `candor.exe` starts
`candor-elevated.exe` from its own folder, so the three always ship together.

The install folder `%LOCALAPPDATA%\Candor` is also the default data folder. The uninstaller
deletes the files it installed and removes the folder only when it is empty, so settings,
history, quarantine and reports stay (the generated `installer.nsi`).

Portable mode: with `portable.marker` beside the executables, settings (`config.toml`), the
exclusion list, history, audit log, logs, plans and reports go to a `data` folder beside them;
without it they go to `%LOCALAPPDATA%\Candor`. The GUI's WebView2 data follows the same folder
(`<data folder>\webview`, `candor_gui::webview_data_dir`), so nothing goes to WebView2's default
`%LOCALAPPDATA%\local.candor.gui`. Quarantined files always stay in the store on their own
volume. Code: `candor_core::data_location`.

Reproducibility: every cargo build of the release adds `--remap-path-prefix` for cargo's home
(`/cargo`), the workspace (`/candor`) and the target folder (`/target`) to the flags already
set, so no path of the build PC is embedded. The portable folder's file times come from
`SOURCE_DATE_EPOCH`, else from the HEAD commit time (without either, the build times stay and the
run says so), and `tar` runs with `TZ=UTC0`. The CI `release` job restores no build-output cache,
so every release compiles from an empty target folder.

Byte-identical output across PCs is **not verified**: no two PCs (or two CI runs) have built the
same tag and compared the files. Even with the same pinned tools, these files are expected to
differ between two builds, so do not compare releases by `SHA256SUMS.txt` alone:

- the SBOMs in `sbom\`: each CycloneDX file carries its creation timestamp and a random serial
  number;
- `toolchain.txt`: it records the build PC's tools (the Windows SDK and linker banners can differ
  even when the pinned tools match);
- every signed file (the three executables and the installer), when signing: the signature holds
  the timestamp from the timestamp server;
- `SHA256SUMS.txt`, and the zip and installer whenever a file inside them differs.

Whether the executables themselves match across PCs is the open question this check would answer.

## One-command release

`scripts/Release.ps1` wraps `cargo xtask release` with the version bump and the gates.

| Switch | Effect |
|---|---|
| `-Version x.y.z` | Required. Only `x.y.z` is accepted (no pre-release or build metadata). |
| `-OutDir DIR` | New or empty output folder. Default `D:\release\candor-<version>`; on a PC without `D:`, `<Candor>\release\candor-<version>` (gitignored) with a warning. A relative path is taken from your current folder. |
| `-SignCommand '...'` | Sign with this command (see "Signing"); exported as `CANDOR_SIGN_COMMAND` for the run. Without it, an existing `CANDOR_SIGN_COMMAND` is used; with neither, the release is unsigned. |
| `-SignTool PATH` | Full path of `signtool.exe`, exported as `CANDOR_SIGNTOOL`. |
| `-SkipCi` | Skip `cargo xtask ci` and the `CANDOR_TEST_ROOT` check (not recommended). |
| `-AllowToolMismatch` | For a PC that knowingly builds with other tool versions than the pins: the tool-version check below warns instead of stopping, `npm_config_engine_strict` is `false` for the run (its previous value is restored at the end), and the closing summary repeats that the build used other versions. `toolchain.txt` in the output folder records what was used; do not publish such a build as the reference release. |

What it does, in order:

1. Checks the inputs, before anything changes: the version, cargo and npm on the PATH, the cargo
   target folder (`Install-Prerequisites.ps1 -Only target-dir`), the tool versions
   (`Install-Prerequisites.ps1 -Only rust-toolchain,rust-host,node,npm,cargo-nextest,cargo-deny,cargo-about,cargo-cyclonedx`
   in check mode: on exit code 1 the release stops after showing that script's lines and fixes,
   unless `-AllowToolMismatch`), `-SignTool` when given, an empty output folder, and
   `CANDOR_TEST_ROOT` (set, an absolute drive path, not on the system drive, not a `subst` of it,
   on a drive that exists and a folder that exists; when the drive or folder is missing it says
   to attach the VHDX again with `Mount-DiskImage` and names the getting-started subsection "A
   test drive on a PC with only `C:`"). Warns when the working tree has uncommitted changes.
2. `cargo fetch --locked`, then sets the version in five files: `[workspace.package] version` in
   `Cargo.toml`, the workspace entries of `Cargo.lock` (`cargo update --workspace --offline`),
   `crates/candor-gui/frontend/package.json` and `package-lock.json`
   (`npm version <version> --no-git-tag-version --ignore-scripts`), and a
   `## [<version>] - yyyy-MM-dd` heading under `## [Unreleased]` in `CHANGELOG.md` when there is
   none. `tauri.conf.json` has no `version` key, so Tauri uses the crate's.
3. `cargo xtask ci` with `CI=true`, so a missing tool or an unset `CANDOR_TEST_ROOT` fails instead
   of being skipped.
4. `cargo xtask release --out <OutDir>`.

If any step fails, or you press Ctrl+C, the five files get their exact previous bytes back; a
partly written output folder stays for inspection. The script never commits, tags, pushes or
publishes. After a successful run it prints what stays manual: commit the five files, tag
`candor-v<version>`, run `scripts\Test-Release.ps1`, then the release VM checks and publishing.

**If the linker runs out of memory.** By default cargo starts one job per logical CPU. On a PC
with many cores and little free memory, the test or release link can fail with
`LNK1102: out of memory`, often together with `error[E0463]: can't find crate` for a crate that
was half written. That is memory pressure, not a code error. Close other heavy programs, or limit
the jobs for that run, then rerun the same command (the version files were already restored):

```powershell
$env:CARGO_BUILD_JOBS = '10'   # about half the logical CPUs; lower it if the link still fails
.\scripts\Release.ps1 -Version <version>
```

The release-profile link (one codegen unit with LTO) is the slowest and most memory-hungry step.
The 2026-12-20 reproduction on a 20-CPU PC, with another program's browsers also running, failed
once at full parallelism and passed with `CARGO_BUILD_JOBS=10`; the minimum free memory was not
measured.

## Build one variant

Every command runs from the Candor folder; `<target>` is the cargo target folder (see "Build
output folder").

| Variant | Command | Output | Notes |
|---|---|---|---|
| CLI and helper | `cargo build --release --locked -p candor-cli -p candor-elevated` | `<target>\release\candor.exe`, `candor-elevated.exe` | Keep both in one folder: the CLI starts the helper from its own folder. A development build: without the release's `--remap-path-prefix` flags it embeds this PC's paths. |
| GUI, development | `npm ci --prefix crates/candor-gui/frontend`, `npm run build --prefix crates/candor-gui/frontend`, then `cargo run -p candor-gui` | `<target>\debug\candor-gui.exe` | See [getting-started.md](getting-started.md). Shipped GUI binaries come only from `tauri build`. |
| GUI installer, build check | from `crates/candor-gui`, after `npm ci --prefix frontend`: `node frontend/node_modules/@tauri-apps/cli/tauri.js build --bundles nsis -- --locked` | `<target>\release\bundle\nsis\Candor_<version>_x64-setup.exe` | What the CI `gui` job runs. This installer holds only `candor-gui.exe`: never publish it. |
| Complete release, unsigned | `cargo xtask release --out <empty folder>`, or `scripts\Release.ps1 -Version x.y.z` | the installer, the portable zip, `toolchain.txt`, `licenses\`, `sbom\`, `SHA256SUMS.txt` | The default. SmartScreen and Smart App Control treat unsigned files as unknown: for development and testing. |
| Complete release, signed | the same with `CANDOR_SIGN_COMMAND` set, or `Release.ps1 -SignCommand '...'` | the same, signed | See "Signing". |

`cargo xtask release` runs, in order: `npm ci`, `npm run build` and `npm run check:dist` (no
external URL in the built frontend); `cargo build --release --locked -p candor-cli -p
candor-elevated`; signing of those two (only with a signing command); the `licenses\` folder;
staging of the two executables as `crates/candor-gui/binaries/<name>-<host triple>.exe` and of
the license files in `crates/candor-gui/licenses/` (both gitignored); `tauri build --bundles
nsis --config <json> -- --locked` in `crates/candor-gui` (the JSON adds `bundle.externalBin`,
`bundle.resources` and, when signing, `signCommand`); a check that the generated `installer.nsi`
installs all of them; `signtool verify /pa` (when signing); the portable folder and zip; the
SBOMs; `toolchain.txt`; `SHA256SUMS.txt`. The release profile (workspace `Cargo.toml`): `codegen-units = 1`,
`lto = true`, `opt-level = "s"`, `strip = true`, `panic = "unwind"`.

## Signing

Releases are unsigned by default. Signing runs only when `CANDOR_SIGN_COMMAND` is set: the
signing program and its arguments, `%1` where the file path goes, double quotes grouping words
that contain spaces. It is read from the environment only and never written to a file (Tauri
receives it through `--config`). Keep secrets out of it: the key stays in the certificate store,
the hardware token or the signing service.

What gets signed: `cargo xtask release` signs `candor.exe` and `candor-elevated.exe` before the
GUI bundle; Tauri signs `candor-gui.exe` and the installer with the same command; then
`signtool verify /pa` runs on all four. The zip and the hash list are made after signing.

The program is started as written, so name `signtool.exe` by its full path unless its folder is
on the PATH. `CANDOR_SIGNTOOL` (the same path) is what the tool check and `signtool verify` use.
Find the SDK's copies with:

```powershell
Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe"
```

The paths, thumbprints and URLs below are placeholders or examples.

### Route 1: OV certificate selected by thumbprint

The certificate sits in your certificate store or on a hardware token whose driver exposes it
there. Find its thumbprint, then release:

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter

Set-ExecutionPolicy -Scope Process Bypass
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
.\scripts\Release.ps1 -Version 0.2.0 -SignTool $signtool `
  -SignCommand "`"$signtool`" sign /fd SHA256 /tr <timestamp URL of your CA> /td SHA256 /sha1 <certificate thumbprint> %1"
```

Run the script in the same PowerShell session as here: Windows PowerShell 5.1 drops the inner
double quotes when it passes such an argument to a new `powershell.exe`. Without the script: set
`$env:CANDOR_SIGN_COMMAND` and `$env:CANDOR_SIGNTOOL` to the same values and run
`cargo xtask release --out <empty folder>`.

### Route 2: Microsoft Artifact Signing

The certificate lives in Microsoft's signing service; `signtool` calls it through the service's
client dlib (NuGet package `Microsoft.Trusted.Signing.Client`) with a `metadata.json`:

```json
{
  "Endpoint": "https://<region>.codesigning.azure.net",
  "CodeSigningAccountName": "<signing account name>",
  "CertificateProfileName": "<certificate profile name>"
}
```

```powershell
az login   # the dlib signs in with your Azure identity (DefaultAzureCredential)
Set-ExecutionPolicy -Scope Process Bypass
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
.\scripts\Release.ps1 -Version 0.2.0 -SignTool $signtool `
  -SignCommand "`"$signtool`" sign /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 /dlib `"<client folder>\bin\x64\Azure.CodeSigning.Dlib.dll`" /dmdf `"<folder>\metadata.json`" %1"
```

The package name, the dlib path inside it, the metadata keys and the timestamp URL are taken from
Microsoft's Trusted Signing documentation (the service's earlier name) and were not tried here:
check the current page before the first signed release, and record the client version used in
`PROGRESS.md`.

### Signing in CI

The `release` job passes the pipeline variables `CANDOR_SIGN_COMMAND` (secret) and
`CANDOR_SIGNTOOL` to `cargo xtask release` when they are defined; when `CANDOR_SIGNTOOL` is not
defined it uses the newest `signtool.exe` under `Windows Kits\10\bin` and logs its path. Without
`CANDOR_SIGN_COMMAND` the release is unsigned and the run logs a warning. Because the program is
started as written, the command in the variable must name signtool by the full path the log shows
(or the path in `CANDOR_SIGNTOOL`). A hardware token cannot reach a Microsoft-hosted agent: route
1 with a token needs a self-hosted agent. See [CONTRIBUTING.md](../CONTRIBUTING.md), "Set up the
Azure pipeline".

Signed files still start without SmartScreen reputation; it grows with downloads and carries over
to later versions signed by the same identity. Before the first signed release, set `publisher`
in `crates/candor-gui/tauri.conf.json` (now `Candor`) to the name of the signing identity.

## Checking a release

On the build PC, read-only:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Release.ps1 -ReleaseDir <release folder>
```

It checks the folder layout (the installer, the zip, `toolchain.txt`, `licenses\`, `sbom\`,
`SHA256SUMS.txt`), every `SHA256SUMS.txt` line and that every published file is listed, the
zip's contents, the VERSIONINFO strings, manifest level and signature of each executable and of
the installer, and the installer's file list when 7-Zip is installed. `-RequireSigned` turns
"unsigned" into a failure; `-Version` sets the expected version (default: from the zip's name);
`-WorkDir` sets where the zip is extracted (default `TEMP`). It ends with a line
`Summary: <n> passed, <n> failed, <n> warnings, <n> skipped`; exit code 1 on any failure.

The CI `release` job runs the same read-only check on the folder it publishes
(`$(Build.ArtifactStagingDirectory)\candor-release`), after `cargo xtask release` and before
the artifact is published, with `-RequireSigned` when the run signed. A failure stops the job, so
no artifact is published.

A downloaded file by hand (compare with its line in `SHA256SUMS.txt`):

```powershell
Get-FileHash -Algorithm SHA256 .\Candor_0.1.0_x64-setup.exe
certutil -hashfile .\Candor_0.1.0_x64-setup.exe SHA256
```

```bash
sha256sum -c SHA256SUMS.txt
```

Signature: `signtool verify /pa /v <file>`, or the file's Properties > Digital Signatures tab.

## Release VM checks (clean machine, never a developer's PC)

On a throwaway VM, signed in as a standard user, with the release folder copied in:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Release.ps1 -ReleaseDir <release folder> -OnThrowawayVm
```

It refuses to run elevated or when Candor is already installed. It installs silently (`/S`),
checks the per-user uninstall entry and `DisplayVersion`, the installed files and executables,
runs `candor.exe --version`, uninstalls (`uninstall.exe /S`) and checks that everything is gone.
The silent flags have not run on a VM yet (unverified until the first run).

Still by hand on the VM:

- The portable zip on a clean profile: the `data` folder (with `data\webview` after the GUI
  starts) appears beside the executables, and nothing is written to `%LOCALAPPDATA%\Candor` or
  `%LOCALAPPDATA%\local.candor.gui`.
- A schedule set in the installed GUI starts the installed `candor.exe`.
- No network request at GUI start-up: an outbound firewall rule that blocks and logs
  `candor-gui.exe`, then start it and confirm the log stays empty (needs administrator rights, so
  the script does not do it).

## Security software and false positives

Candor reads disks, lists processes and has an elevated helper, which can match antivirus
heuristics. What the release does against it: one signing identity for every file (when signed);
raw-disk and admin code only in `candor-elevated.exe`; no packers, obfuscation or bundled
software; full VERSIONINFO; published hashes, license reports and SBOMs; `--locked` builds with a
pinned toolchain.

If a release is flagged:

1. Microsoft Defender: submit the file at the Microsoft Security Intelligence portal
   (https://www.microsoft.com/en-us/wdsi/filesubmission), choosing the software developer
   option, with the version, the SHA-256 from `SHA256SUMS.txt` and a short description of
   what the program does and why it reads disks.
2. Other vendors: each has its own false-positive form; the list of forms is still to be
   gathered and checked (unverified) before the first public release.
3. Record each submission (date, vendor, file hash, outcome) in `PROGRESS.md`.

## Publishing

Hand over the installer, the zip, `licenses\`, `sbom\` and `SHA256SUMS.txt` together. Where
releases are published is not decided yet (below); CI keeps them only as the pipeline artifact
`candor-release`, which expires with the pipeline's retention.

## Updates

There is no auto-updater and no update check (rule 9: an update check would tell a server
the tool is in use). Users check for new versions by hand.

## Needs your decision

These stay open; nothing in the repository answers them yet.

- **Publish destination**: where releases go (for example Azure Artifacts Universal Packages, a
  GitHub Release or a file share), and which location the About page should show (it shows the
  version, data folder, portable flag and rules today).
- **Signing route and publisher**: which route the first signed release uses (route 1 or 2
  above, or the Store), and the publisher name for `tauri.conf.json`.
- **ARM64**: an `aarch64-pc-windows-msvc` build (not in `rust-toolchain.toml`; no CI job builds
  it).
- **Offline WebView2**: a second installer that carries the WebView2 runtime instead of
  downloading the bootstrapper.
- **Offline release path**: pre-seeded NSIS (see "NSIS") so a release builds without the network.
- **MSRV job**: the workspace declares `rust-version = "1.92"` while the toolchain is pinned at
  1.100.1; no job builds with 1.92. Keep 1.92 and add an MSRV job, or raise `rust-version`.
- **Coverage job**: `llvm-tools-preview` is installed but unused; drop it, or add the planned
  coverage and geiger job with pinned cargo-llvm-cov and cargo-geiger.
- **Release VM pool**: which disposable VM runs `Test-Release.ps1 -OnThrowawayVm` and the
  firewall check.
