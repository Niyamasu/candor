# candor-core

`candor-core` is the Candor core library: all Candor logic with no user interface and no OS calls. It is synchronous and generic over the `candor-os` traits, so a front end passes the Windows implementations and tests pass the in-memory fakes from `candor-testkit`. Source: `src/lib.rs:1-4`.

This page is for developers who consume or change the library. For the product, see the [workspace README](../../README.md). For the full public surface, see the [API reference](docs/api.md).

## What it provides

| Area | Public modules | Source |
|---|---|---|
| Storage scan and analyses | `storage` (scan model, size accounting, largest, old, duplicates, empty folders, broken shortcuts, paged tree) | `src/lib.rs:6-7`, `src/storage.rs:12-19` |
| Resources | `resources` (memory reconciliation, process grouping, sampler, trend test) | `src/lib.rs:8-9` |
| Cleaning engine | `cleaning` (rule matching, cleanup plan, plan hash, dry run, confirmation), `execute` (confirmed-plan executor), `quarantine` (store, journal, restore, purge), `elevation` (elevated-helper protocol) | `src/lib.rs:10-14` |
| Audit, history, reports | `audit` (hash-chained audit log and its verifier), `history` (SQLite history), `report` (JSON, Markdown and HTML reports) | `src/lib.rs:15-16` |
| Care | `care` (care plan, confirmation, change records, restore-point offer), used by `startup`, `software` and `disks` | `src/lib.rs:17-18` |
| Scheduling, privacy, data folder | `schedule`, `privacy`, `data_location` | `src/lib.rs:19-21` |
| Configuration, logging, errors | `config`, `logging`, `limitation`, `error` | `src/lib.rs:22-24`, `src/lib.rs:28-45` |
| Recovery | `recovery` (file-recovery scan, plan and restore) | `src/lib.rs:36` (module declared; purpose from the module name, `TODO(verify)`: recovery scope not described in `lib.rs` docs, searched `src/lib.rs`) |

The crate sets `#![forbid(unsafe_code)]` (`src/lib.rs:26`) and re-exports `CoreError` and `Limitation`, `LimitationSeverity`, `Message`, `MessageArg` at the root (`src/lib.rs:47-48`).

## Features

- `mft` (on by default): the fast storage scan through the NTFS master file table; additive. Source: `Cargo.toml` `[features]`.

## Who uses it

`candor-cli` and `candor-gui` both depend on it as `candor-core.workspace = true`. Sources: `../candor-cli/Cargo.toml:20`, `../candor-gui/Cargo.toml:20`. The GUI crate describes itself as "Tauri 2 command handlers over candor-core" (`../candor-gui/Cargo.toml:3`).

## Dependencies on other workspace crates

`candor-os`, `candor-fs-parsers`, `candor-rules` (runtime); `candor-testkit` (dev); `candor-os-windows` (dev, Windows only). Source: `Cargo.toml`.

## Typical flow

1. Build a `cleaning::CleanupPlan` with `cleaning::build_plan` (`src/cleaning/builder.rs:121`).
2. Confirm it into a `cleaning::ConfirmedPlan` (`src/cleaning/confirm.rs:30`).
3. Run it with `execute::Executor::run` (`src/execute/executor.rs:148`).
4. Write the reports with `report::execution_report::to_json` or `to_markdown`.

The care flow is the same shape with `care::CarePlan`, `care::dry_run` and `care::execute` (`src/care/executor/messages.rs:18`, `src/care/executor.rs:257`).

## Related documents

- [Workspace README](../../README.md)
- [Plan](../../docs/PLAN.md), [progress](../../PROGRESS.md), [rules changelog](../../rules/CHANGELOG.md)
- Architecture page: `TODO(verify)`: no architecture page found (searched `../../docs/`, `../../README.md`).
- Changelog for this crate: `TODO(verify)`: no crate-level `CHANGELOG.md` exists (searched `crates/candor-core/`); the library deliverable set also lists one.

## Not covered

No runbook: this is a library. Tests, benches (`storage`, `budget`) and the `candor-testkit` fakes are described in the workspace documents, not here.
