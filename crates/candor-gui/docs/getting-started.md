# Get started with candor-gui

This page shows a developer how to set up, run and build the Candor desktop GUI. It does not cover the CLI or the release; for those see [the release guide](../../../docs/RELEASE.md).

## Prerequisites

The full list with install commands is [RELEASE.md](../../../docs/RELEASE.md), "Tools"; `scripts\Install-Prerequisites.ps1` (from the Candor folder) checks this PC against it and changes nothing unless given `-Install`.

| Tool | Version | Source |
|---|---|---|
| Rust toolchain | pinned `1.100.1` (`rust-toolchain.toml`); the workspace's `rust-version = "1.92"` is a declared minimum that no build checks yet | `../../../rust-toolchain.toml`, `../../../Cargo.toml:11` |
| Visual Studio Build Tools | 2022 or later with the MSVC C++ tools (`VCTools` workload, `VC.Tools.x86.x64`) | `../../../ci/tools.toml` `[msvc]` |
| Windows SDK | `10.0.26100.0` or newer (`rc.exe`, used by the CLI and helper build scripts; `signtool.exe` for signing) | `../../../ci/tools.toml` `[msvc]` |
| Node.js | `22.22.2` | `../../../.nvmrc`, `../frontend/package.json:8-11` |
| npm | `10.9.2` or newer, ships with Node; `npm ci` uses `package-lock.json` | `../frontend/package.json:8-11` |
| WebView2 runtime | Evergreen; needed to run the GUI from source or the portable zip; the installer downloads a bootstrapper | `../tauri.conf.json:43-46` |

## Install the frontend dependencies

1. Open a shell in `crates/candor-gui/frontend`.
2. Run `npm ci`. The Tauri CLI comes from the `@tauri-apps/cli` devDependency (2.13.1 in `package-lock.json`).

## Development loop

1. Run the frontend checks: `npm run typecheck` and `npm test` (Source: `../frontend/package.json:12-18`).
2. Build the frontend: `npm run build`. Vite writes `frontend/dist` (Source: `../frontend/vite.config.ts:11`).
3. Build and run the Rust side from the Candor folder, for example `cargo run -p candor-gui`. If `frontend/dist/index.html` is missing, `build.rs` copies `frontend-fallback/index.html` there so the crate still compiles (Source: `../build.rs:4-6`).

`tauri.conf.json` defines no `devUrl`, so there is no hot-reload dev server configured. `TODO(verify): whether npm run tauri dev is supported (searched tauri.conf.json, frontend/package.json)`.

Scheduled tasks set in the GUI run `candor.exe` from the GUI's own folder (`../src/lib.rs`, `cli_program`), so a development GUI schedules nothing useful until `candor.exe` is built beside it.

## Production build

Shipped GUI binaries come only from `tauri build`, and the complete installer only from `cargo xtask release` (or `scripts\Release.ps1`), which builds and stages `candor.exe` and `candor-elevated.exe` first and passes them to Tauri as `bundle.externalBin`. See [RELEASE.md](../../../docs/RELEASE.md), "Build one variant".

To check that the installer builds (what the CI `gui` job runs), from `crates/candor-gui` after `npm ci --prefix frontend`:

```powershell
node frontend/node_modules/@tauri-apps/cli/tauri.js build --bundles nsis -- --locked
```

`beforeBuildCommand` runs `npm run build` in `frontend` (Source: `../tauri.conf.json:6-10`), and the only bundle target is `nsis` (Source: `../tauri.conf.json:33`). This installer holds only `candor-gui.exe`: never publish it. `npm run check:dist` fails (exit 1) when `dist` holds an external URL or no `index.html` (Source: `../frontend/scripts/check-dist.mjs:11`); `cargo xtask release` runs it before every release.

The first installer build downloads the NSIS tool set (NSIS 3.13 and the `nsis_tauri_utils` 0.6.1 plug-in into `%LOCALAPPDATA%\tauri`), so it needs the network (Source: `../../../ci/tools.toml` `[nsis]`).

## Configuration the GUI reads

| Name | Effect | Source |
|---|---|---|
| `LOCALAPPDATA` (environment variable) | Data folder is under it unless portable; the GUI fails to start when it is unset | `../src/lib.rs:253` |
| `portable.marker` (file beside the exe) | Makes the copy portable, so data stays beside the executable | `../src/lib.rs:254`, `../../candor-core/src/data_location.rs:30` |
| `webview` (folder in the data folder) | WebView2 user data | `../src/lib.rs:72`, `../src/lib.rs:157-160` |
| `start.log` (file in the data folder) | Written when the window cannot start | `../src/lib.rs:63` |
| `tauri.conf.json` | Window `main`, 1200x800, minimum 800x560; strict CSP; capability `main` | `../tauri.conf.json:12-27` |

The GUI reads no other environment variables (Source: grep `env::var` in `src/`, one hit at `../src/lib.rs:253`).
