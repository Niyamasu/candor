# Getting started with Candor

For a developer setting up Candor for the first time: install the tools, build the workspace, run the command-line program and the graphical program, and run the tests. It does not cover releases ([RELEASE.md](RELEASE.md)) or the design ([architecture.md](architecture.md)).

## Prerequisites

The one list of tools, pinned versions and install commands is [RELEASE.md](RELEASE.md), "Tools". The short form:

- **Windows 10 or 11** on x64. The deny policy and license report target `x86_64-pc-windows-msvc` only (`deny.toml:3-7`, `about.toml`).
- **Visual Studio Build Tools 2022 or later with the MSVC C++ tools and a Windows 11 SDK** (`10.0.26100.0` or newer; `ci/tools.toml [msvc]`). The SDK is needed to build, not only to sign: `crates/candor-cli/build.rs` and `crates/candor-elevated/build.rs` embed their manifests with `embed-resource`, which runs `rc.exe`. Install command (needs administrator rights):

  ```powershell
  winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 --add Microsoft.VisualStudio.Component.Windows11SDK.26100"
  ```

- **Rust toolchain 1.100.1**, pinned in `rust-toolchain.toml` with `rustfmt`, `clippy`, `llvm-tools-preview` and the target `x86_64-pc-windows-msvc`; install rustup 1.28.0 or newer with the MSVC host (`winget install --id Rustlang.Rustup --exact --scope user --override "-y --default-toolchain none --default-host x86_64-pc-windows-msvc"`; an older rustup: `rustup self update`) and run `rustup toolchain install` in the Candor folder. Every build uses this pinned toolchain. The workspace also declares `rust-version = "1.92"` (`Cargo.toml:11`), the oldest compiler it claims to support; no build checks 1.92 yet (see [RELEASE.md](RELEASE.md), "Needs your decision"), so use 1.100.1.
- **Node.js 22.22.2** (`.nvmrc`) with npm 10.9.2 or newer, for the GUI frontend (`crates/candor-gui/frontend/package.json`, `engines`). An older Node 22 still runs `npm ci`, with `EBADENGINE` warnings, but `scripts\Release.ps1` stops on it unless you pass `-AllowToolMismatch` (see [RELEASE.md](RELEASE.md), "One-command release").
- **WebView2 runtime** to run the GUI (Windows 11 ships it): `winget install --id Microsoft.EdgeWebView2Runtime --exact`.
- **cargo-nextest 0.9.154** and **cargo-deny 0.22.3** for the full gate (`cargo xtask ci`); cargo-about and cargo-cyclonedx only for releases (`ci/tools.toml [cargo-tools]`).
- **Docker Desktop** with Linux containers, only for `cargo xtask fuzz`.

### Check and install with the setup script

From the Candor folder:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Install-Prerequisites.ps1
```

It checks every item above against the pins and prints `OK`, `MISSING`, `WRONG VERSION` or `WRONG SETTING`, with the fixing command under each line that is not OK; it changes nothing. Add `-Install` to install rustup, the pinned toolchain and the cargo tools (no administrator rights; it asks first, `-WhatIf` shows what would run). Visual Studio, the SDK, Node.js, WebView2 and Docker need administrator rights, so the script only prints their commands. The switches are in [RELEASE.md](RELEASE.md), "The setup script".

## Build

1. Open a shell in `<clone>\Candor` (the Candor folder of your clone, not the repository root).
2. Run `cargo build --workspace`.

`.cargo/config.toml` sets `target-dir = "D:/Rust/target/candor"`, the build output folder of the PC Candor was written on, and the alias `cargo xtask` for `cargo run --locked -p xtask --`. On a PC without a `D:` drive, set `CARGO_TARGET_DIR` to another folder (it overrides the line), or change that one line, for example to `target-dir = "target"`. The setup script's `target-dir` check reports `WRONG SETTING` with both fixes. Details: [RELEASE.md](RELEASE.md), "Build output folder".

## Run the command-line program

The binary is `candor` from the crate `candor-cli` (`crates/candor-cli/Cargo.toml:16-17`).

1. Run `cargo run -p candor-cli -- scan D:\Projects`, where `D:\Projects` is the folder to analyse (an example).
2. Run `cargo run -p candor-cli -- resources` for live memory, CPU, I/O and GPU use.

The full command list is in the "Usage" section of [README.md](../README.md). Phase 2 commands take `--data-dir DIR`; the default data folder is `%LOCALAPPDATA%\Candor` (see [architecture.md](architecture.md), "Where data lives"). Commands that use the elevated helper look for `candor-elevated.exe` beside `candor.exe`, so build both (`cargo build -p candor-cli -p candor-elevated`).

## Run the graphical program

The binary is `candor-gui` (`crates/candor-gui/Cargo.toml:16-17`). The frontend is a Vue 3 + TypeScript app in `crates/candor-gui/frontend` with these npm scripts (`crates/candor-gui/frontend/package.json:12-18`): `build`, `typecheck`, `test`, `check:dist` and `tauri`.

1. Run `npm ci` in `crates/candor-gui/frontend` (the `cargo xtask ci` frontend gate starts with `npm ci`, `xtask/src/ci.rs:134`).
2. Run `npm run build` in the same folder. This writes `frontend/dist`, which `crates/candor-gui/tauri.conf.json:6` serves.
3. Run `cargo run -p candor-gui` from the Candor folder.

If you skip steps 1 and 2, `crates/candor-gui/build.rs` copies `frontend-fallback/index.html` to `frontend/dist` so the crate still compiles, but the window shows the fallback page, not the real interface (`crates/candor-gui/build.rs:1-6`).

TODO(verify): whether `npm run tauri dev` is a supported workflow (searched `crates/candor-gui/tauri.conf.json`, which has no `beforeDevCommand` or `devUrl`).

Shipped GUI binaries and the installer come only from `cargo xtask release`; see [RELEASE.md](RELEASE.md), "Build one variant".

## Run the tests

1. Create a folder on a drive other than the system drive, for example `E:\CandorTestRoot`, and set `CANDOR_TEST_ROOT` to it. Tests that create files refuse to run anywhere else (`crates/candor-testkit/src/sandbox.rs:1-2`). On a PC with only `C:`, attach a VHDX as a second drive, as described in "A test drive on a PC with only `C:`" below; a `subst` drive of `C:` is refused.
2. Run `cargo nextest run --workspace --all-features` (the command `cargo xtask ci` uses, `xtask/src/ci.rs:83`).
3. Run `cargo test --doc --workspace --all-features` for doctests, which nextest does not run (`xtask/src/ci.rs:87`).
4. Run the frontend tests with `npm run test` in `crates/candor-gui/frontend`.

`.config/nextest.toml` runs the process-measuring, self-cost, quarantine-kill and named-pipe tests one at a time (`test-groups` with `max-threads = 1`, `.config/nextest.toml:8-12`); the rest run in parallel.

To run every gate at once, use `cargo xtask ci`: format check, structural checks, clippy, tests, docs, cargo-deny and the frontend gate (`xtask/src/ci.rs`). Without `CANDOR_TEST_ROOT` it lists the temp-tree tests as skipped on a local run and fails on CI (`CI=true` or Azure's `TF_BUILD`). The other opt-in variables are listed in [CONTRIBUTING.md](../CONTRIBUTING.md), "Environment variables".

### A test drive on a PC with only `C:`

The test sandbox refuses the system drive and a `subst` of it (`crates/candor-testkit/src/sandbox.rs`), but a VHDX attached under its own drive letter is a separate NTFS volume and is accepted. Creating and attaching it needs an administrator terminal, so you run these steps yourself; Candor's scripts never elevate. The file `C:\CandorTest.vhdx`, the 4 GB maximum and the letter `T` are examples: use any free letter. The file grows only as the tests write (`type=expandable`).

1. Open PowerShell with "Run as administrator", start `diskpart` and type:

   ```text
   create vdisk file="C:\CandorTest.vhdx" maximum=4096 type=expandable
   attach vdisk
   create partition primary
   format fs=ntfs quick label=CandorTest
   assign letter=T
   exit
   ```

   The same with PowerShell cmdlets, in the administrator terminal. `New-VHD` comes from the Hyper-V PowerShell module, which Windows Home does not have; without it, create the file with `create vdisk` in `diskpart` as above and go on from `Mount-DiskImage`. The other cmdlets are in the built-in Storage module.

   ```powershell
   New-VHD -Path C:\CandorTest.vhdx -SizeBytes 4GB -Dynamic
   Mount-DiskImage -ImagePath C:\CandorTest.vhdx
   $disk = Get-DiskImage -ImagePath C:\CandorTest.vhdx | Get-Disk
   Initialize-Disk -Number $disk.Number -PartitionStyle MBR
   New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter T |
       Format-Volume -FileSystem NTFS -NewFileSystemLabel CandorTest -Confirm:$false
   ```

2. In a normal (not elevated) terminal, create the folder and set the variable for your user, then open a new terminal so it sees the variable:

   ```powershell
   New-Item -ItemType Directory -Path T:\CandorTestRoot
   [Environment]::SetEnvironmentVariable('CANDOR_TEST_ROOT', 'T:\CandorTestRoot', 'User')
   ```

3. Windows does not attach the VHDX again after a restart. After every reboot, attach it again in an administrator terminal before you run the tests, `cargo xtask ci` or `scripts\Release.ps1`:

   ```powershell
   Mount-DiskImage -ImagePath C:\CandorTest.vhdx
   Get-Volume -DriveLetter T
   ```

   Windows normally gives the volume its letter back. If `Get-Volume` finds no `T:`, set the letter again: `Set-Partition -DiskNumber (Get-DiskImage -ImagePath C:\CandorTest.vhdx | Get-Disk).Number -PartitionNumber 1 -NewDriveLetter T`. While the drive is missing, the temp-tree tests fail when they create their folders, `scripts\Install-Prerequisites.ps1` reports `CANDOR_TEST_ROOT` as `WRONG SETTING`, and `scripts\Release.ps1` stops before it changes anything, naming this subsection.

4. To remove it: `Dismount-DiskImage -ImagePath C:\CandorTest.vhdx` in an administrator terminal, delete the file, and clear the variable with `[Environment]::SetEnvironmentVariable('CANDOR_TEST_ROOT', $null, 'User')`.

## Next steps

- [CONTRIBUTING.md](../CONTRIBUTING.md) for lint, CI, environment variables and license tooling.
- [RELEASE.md](RELEASE.md) to build the installer and the portable zip.
- [architecture.md](architecture.md) for the crate graph.
- [PLAN.md](PLAN.md) and [../PROGRESS.md](../PROGRESS.md) for scope and status.
