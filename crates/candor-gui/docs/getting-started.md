# Get started with candor-gui

This page shows a developer how to set up, run and build the Candor desktop GUI. It does not cover the CLI or the installer release; for those see [the release guide](../../../docs/RELEASE.md).

## Prerequisites

| Tool | Version | Source |
|---|---|---|
| Rust toolchain | `1.92` or newer (workspace `rust-version`) | `../../Cargo.toml:11` |
| Node.js | `>=22.13.0` | `../frontend/package.json:8` |
| npm | comes with Node; `npm ci` uses `package-lock.json` | `../../../docs/RELEASE.md:38` |
| WebView2 | needed at run time on Windows; the installer downloads a bootstrapper | `../tauri.conf.json:49-52` |

`TODO(verify): other Tauri 2 system prerequisites such as the MSVC build tools (searched tauri.conf.json, docs/RELEASE.md)`.

## Install the frontend dependencies

1. Open a shell in `crates/candor-gui/frontend`.
2. Run `npm ci`. The Tauri CLI comes from the `@tauri-apps/cli` devDependency (Source: `../../../docs/RELEASE.md:38`).

## Development loop

1. Run the frontend checks: `npm run typecheck` and `npm test` (Source: `../frontend/package.json:11-13`).
2. Build the frontend: `npm run build`. Vite writes `frontend/dist` (Source: `../frontend/vite.config.ts:11`).
3. Build and run the Rust side from the workspace root, for example `cargo run -p candor-gui`. If `frontend/dist/index.html` is missing, `build.rs` copies `frontend-fallback/index.html` there so the crate still compiles (Source: `../build.rs:4-6`).

`tauri.conf.json` defines no `devUrl`, so there is no hot-reload dev server configured. `TODO(verify): whether npm run tauri dev is supported (searched tauri.conf.json, frontend/package.json)`.

## Production build

1. In `frontend/`, run `npm run build`.
2. Run `npm run check:dist`. It fails (exit 1) when `dist` holds an external URL or no `index.html` (Source: `../frontend/scripts/check-dist.mjs:11`).
3. Build the installer with the Tauri CLI, `npm run tauri build`. `beforeBuildCommand` already runs `npm run build` in `frontend`, and the only bundle target is `nsis` (Source: `../tauri.conf.json:6-10`, `../tauri.conf.json:31`).

The first installer build downloads the NSIS tool set, so it needs the network (Source: `../../../docs/RELEASE.md:44`).

## Configuration the GUI reads

| Name | Effect | Source |
|---|---|---|
| `LOCALAPPDATA` (environment variable) | Data folder is under it unless portable; the GUI fails to start when it is unset | `../src/lib.rs:253` |
| `portable.marker` (file beside the exe) | Makes the copy portable, so data stays beside the executable | `../src/lib.rs:254`, `../../candor-core/src/data_location.rs:30` |
| `webview` (folder in the data folder) | WebView2 user data | `../src/lib.rs:72`, `../src/lib.rs:157-160` |
| `start.log` (file in the data folder) | Written when the window cannot start | `../src/lib.rs:63` |
| `tauri.conf.json` | Window `main`, 1200x800, minimum 800x560; strict CSP; capability `main` | `../tauri.conf.json:12-27` |

The GUI reads no other environment variables (Source: grep `env::var` in `src/`, one hit at `../src/lib.rs:253`).
