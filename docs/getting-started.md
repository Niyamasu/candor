# Getting started with Candor

For a developer setting up Candor for the first time: install the tools, build the workspace, run the command-line program and the graphical program, and run the tests. It does not cover releases ([RELEASE.md](RELEASE.md)) or the design ([architecture.md](architecture.md)).

## Prerequisites

- **Windows 10 or 11 and the MSVC build tools** (`README.md`, "Build"). The deny policy and license report target `x86_64-pc-windows-msvc` only (`deny.toml:3-7`, `about.toml`).
- **Rust toolchain** pinned in `rust-toolchain.toml`: channel `1.100.1` with `rustfmt`, `clippy` and `llvm-tools-preview` (`rust-toolchain.toml:2-3`). rustup installs it on the first `cargo` call in the folder. The workspace sets `edition = "2024"` and `rust-version = "1.92"` (`Cargo.toml:7-12`).
- **Node.js 22.13.0 or newer** for the GUI frontend (`crates/candor-gui/frontend/package.json:10-12`).
- **cargo-nextest** and **cargo-deny** for the full gate (`cargo xtask ci`); the CI job installs both (`ci/azure-pipelines.yml:149`).
- **Docker**, only for `cargo xtask fuzz` (`README.md`, "Build").

## Build

1. Open a shell in `C:\MPortifolio\Candor` (the Candor folder, not the monorepo root).
2. Run `cargo build --workspace`.

`.cargo/config.toml` sets `target-dir = "D:/Rust/target/candor"` (`.cargo/config.toml:2`) and the alias `cargo xtask` for `cargo run -p xtask --` (`.cargo/config.toml:5`). Remove or change the `target-dir` line if you have no `D:` drive.

## Run the command-line program

The binary is `candor` from the crate `candor-cli` (`crates/candor-cli/Cargo.toml:16-17`).

1. Run `cargo run -p candor-cli -- scan D:\Projects`, where `D:\Projects` is the folder to analyse.
2. Run `cargo run -p candor-cli -- resources` for live memory, CPU, I/O and GPU use.

The full command list is in the "Usage" section of [README.md](../README.md). Phase 2 commands take `--data-dir DIR`; the default data folder is `%LOCALAPPDATA%\Candor` (see [architecture.md](architecture.md), "Where data lives").

## Run the graphical program

The binary is `candor-gui` (`crates/candor-gui/Cargo.toml:16-17`). The frontend is a Vue 3 + TypeScript app in `crates/candor-gui/frontend` with these npm scripts (`crates/candor-gui/frontend/package.json:13-18`): `build`, `typecheck`, `test`, `check:dist` and `tauri`.

1. Run `npm ci` in `crates/candor-gui/frontend` (the `cargo xtask ci` frontend gate starts with `npm ci`, `xtask/src/ci.rs:128`).
2. Run `npm run build` in the same folder. This writes `frontend/dist`, which `crates/candor-gui/tauri.conf.json:6` serves.
3. Run `cargo run -p candor-gui` from the Candor folder.

If you skip steps 1 and 2, `crates/candor-gui/build.rs` copies `frontend-fallback/index.html` to `frontend/dist` so the crate still compiles, but the window shows the fallback page, not the real interface (`crates/candor-gui/build.rs:1-6`).

TODO(verify): whether `npm run tauri dev` is a supported workflow (searched `crates/candor-gui/tauri.conf.json`, which has no `beforeDevCommand` or `devUrl`).

## Run the tests

1. Create a folder on a drive other than the system drive, for example `D:\CandorTestRoot`, and set `CANDOR_TEST_ROOT` to it. Tests that create files refuse to run anywhere else (`README.md`, "Build"; `crates/candor-testkit/src/sandbox.rs:1-2`).
2. Run `cargo nextest run --workspace --all-features` (the command `cargo xtask ci` uses, `xtask/src/ci.rs:77`).
3. Run `cargo test --doc --workspace --all-features` for doctests, which nextest does not run (`xtask/src/ci.rs:80-83`).
4. Run the frontend tests with `npm run test` in `crates/candor-gui/frontend`.

`.config/nextest.toml` runs the process-measuring, quarantine-kill and named-pipe tests one at a time (`test-groups` with `max-threads = 1`, `.config/nextest.toml:9-12`); the rest run in parallel.

To run every gate at once, use `cargo xtask ci`: format check, structural checks, clippy, tests, docs, cargo-deny and the frontend gate (`xtask/src/ci.rs:21-28`). Without `CANDOR_TEST_ROOT` it lists the temp-tree tests as skipped on a local run and fails on CI (`xtask/src/ci.rs:35-47`).

## Next steps

- [CONTRIBUTING.md](../CONTRIBUTING.md) for lint, CI and license tooling.
- [architecture.md](architecture.md) for the crate graph.
- [PLAN.md](PLAN.md) and [../PROGRESS.md](../PROGRESS.md) for scope and status.
