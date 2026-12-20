# candor-gui

`candor-gui` is the Candor desktop app: a Tauri 2 window that shows a Vue 3 frontend and calls Rust command handlers over `candor-core`, `candor-os` and `candor-rules`. It builds `candor-gui.exe`. Everything stays on the local PC (Source: `frontend/package.json:4`, `Cargo.toml:3`, `Cargo.toml:19-23`, `tauri.conf.json:58`).

This page is for developers changing the GUI. For the whole product see [the Candor README](../../README.md), [the plan](../../docs/PLAN.md) and [the release guide](../../docs/RELEASE.md). To set up and build, see [getting started](docs/getting-started.md).

## Backend and frontend split

| Part | Folder | What it holds | Source |
|---|---|---|---|
| Backend (Rust) | `src/` | `lib.rs` (`run`), `main.rs`, `state.rs`, `error.rs`, `text.rs`, and `commands/` with one module per page | `src/lib.rs:111`, `src/commands.rs:1` |
| Frontend | `frontend/` | Vue 3 + TypeScript app built by Vite into `frontend/dist`; pages in `frontend/src/pages/` | `frontend/package.json:4`, `frontend/vite.config.ts:6-14` |
| Window and bundle config | `tauri.conf.json`, `capabilities/main.json` | One window, label `main`, NSIS installer, a Content Security Policy | `tauri.conf.json:12-20`, `tauri.conf.json:34` |

Frontend framework: Vue `3.5.48` with Vite `8.4.4`, TypeScript, `@tanstack/vue-virtual` and `@tauri-apps/api` (Source: `frontend/package.json:21-32`). Pages: `StoragePage`, `CleaningPage`, `UndoPage`, `RecoverPage`, `ReportsPage`, `SchedulePage`, `PrivacyPage`, `AboutPage` (Source: `frontend/src/pages/`).

`run()` builds the state with the Windows services, registers the commands and runs the window (Source: `src/lib.rs:111-141`). The binary has no console; a start failure goes to `start.log` in the data folder (Source: `src/main.rs:13-17`, `src/lib.rs:63`).

## Tauri commands

The frontend calls these through `invoke`. All 17 are listed in `generate_handler!` (Source: `src/lib.rs:132-150`), declared in `build.rs`, and granted by name in `capabilities/main.json`; a test checks the three lists agree (Source: `build.rs:5-9`).

| Command | Defined at |
|---|---|
| `ui_text` | `src/commands/app.rs:48` |
| `app_info` | `src/commands/app.rs:58` |
| `scan_start` | `src/commands/tree.rs:106` |
| `tree_page` | `src/commands/tree.rs:120` |
| `plan_build` | `src/commands/plan.rs:115` |
| `plan_execute` | `src/commands/plan.rs:128` |
| `undo_list` | `src/commands/undo.rs:81` |
| `undo_restore` | `src/commands/undo.rs:91` |
| `recover_list` | `src/commands/recover.rs:96` |
| `recover_files` | `src/commands/recover.rs:111` |
| `report_html` | `src/commands/reports.rs:70` |
| `type_trends` | `src/commands/reports.rs:80` |
| `schedule_get` | `src/commands/schedule.rs:92` |
| `schedule_set` | `src/commands/schedule.rs:103` |
| `privacy_items` | `src/commands/privacy.rs:102` |
| `privacy_open_page` | `src/commands/privacy.rs:112` |
| `privacy_plan` | `src/commands/privacy.rs:126` |

## npm scripts

Run these from `frontend/` (Source: `frontend/package.json:10-16`).

| Script | Runs |
|---|---|
| `npm run tauri` | the Tauri CLI (`tauri`) |
| `npm run build` | `vite build` |
| `npm run typecheck` | `vue-tsc --noEmit` |
| `npm test` | `vitest run` |
| `npm run check:dist` | `node scripts/check-dist.mjs` |

## Limits

- This is a desktop app: it exposes no HTTP API. Its only interface is the command list above.
- `TODO(verify): the exact cargo and tauri dev command lines used by CI (searched .github, docs/RELEASE.md)`.
