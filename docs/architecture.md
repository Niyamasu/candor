# Candor architecture

For a developer changing the code: which workspace crate depends on which, how the layers are enforced, and where Candor keeps its data. It does not cover the plan or the release process; see [PLAN.md](PLAN.md) and [RELEASE.md](RELEASE.md).

## Workspace

The Cargo workspace has nine crates under `crates/` plus `xtask` (`Cargo.toml:3`); `fuzz` is excluded (`Cargo.toml:4`). Each crate's role is its `description` in its own `Cargo.toml`:

| Crate | Role |
|---|---|
| `candor-cli` | The `candor` command-line front end (`crates/candor-cli/Cargo.toml:4`). |
| `candor-gui` | The graphical front end: Tauri 2 command handlers over `candor-core` (`crates/candor-gui/Cargo.toml:4`). |
| `candor-core` | All Candor logic: scan model, analyses, resources, cleaning plans, quarantine, history, audit and reports; no UI and no OS calls (`crates/candor-core/Cargo.toml:4`). |
| `candor-os` | OS-neutral traits and types for the OS capabilities Candor reads (`crates/candor-os/Cargo.toml:4`). |
| `candor-os-windows` | Windows implementation of the `candor-os` traits (`crates/candor-os-windows/Cargo.toml:4`). |
| `candor-fs-parsers` | Pure, bounds-checked parsers of on-disk, registry and IOCTL byte formats; no OS calls (`crates/candor-fs-parsers/Cargo.toml:4`). |
| `candor-rules` | Cleanup rule schema, loader and validation; the rule data lives in `rules/` (`crates/candor-rules/Cargo.toml:4`). |
| `candor-elevated` | The one-shot elevated helper: one size-limited request over a private named pipe, guards re-checked, one operation, exit (`crates/candor-elevated/Cargo.toml:4`). |
| `candor-testkit` | Test-only support: the `Sandbox` guard, temp-tree builders and in-memory fakes of every `candor-os` trait (`crates/candor-testkit/Cargo.toml:4`). |

## Dependency graph

Edges are the `[dependencies]` entries that name another workspace crate (normal dependencies, including `[target.'cfg(windows)'.dependencies]`). `candor-testkit` edges from `[dev-dependencies]` are drawn dashed.

```mermaid
graph TD
    cli[candor-cli] --> core[candor-core]
    cli --> os[candor-os]
    cli --> rules[candor-rules]
    cli --> oswin[candor-os-windows]
    gui[candor-gui] --> core
    gui --> os
    gui --> rules
    gui --> oswin
    elevated[candor-elevated] --> core
    elevated --> os
    elevated --> fsp[candor-fs-parsers]
    elevated --> oswin
    core --> os
    core --> fsp
    core --> rules
    os --> fsp
    oswin --> os
    testkit[candor-testkit] --> os
    testkit --> fsp
    cli -.dev.-> testkit
    gui -.dev.-> testkit
    core -.dev.-> testkit
    elevated -.dev.-> testkit
    oswin -.dev.-> testkit
```

Text equivalent (arrow means "depends on"):

- `candor-cli` -> `candor-core`, `candor-os`, `candor-rules`, `candor-os-windows` (Windows only) (`crates/candor-cli/Cargo.toml:20-33`).
- `candor-gui` -> `candor-core`, `candor-os`, `candor-rules`, `candor-os-windows` (Windows only) (`crates/candor-gui/Cargo.toml:20-31`).
- `candor-elevated` -> `candor-core`, `candor-fs-parsers`, `candor-os`, `candor-os-windows` (Windows only) (`crates/candor-elevated/Cargo.toml:20-28`).
- `candor-core` -> `candor-os`, `candor-fs-parsers`, `candor-rules` (`crates/candor-core/Cargo.toml:11-13`).
- `candor-os` -> `candor-fs-parsers` (`crates/candor-os/Cargo.toml:11`).
- `candor-os-windows` -> `candor-os` (`crates/candor-os-windows/Cargo.toml:11`).
- `candor-testkit` -> `candor-fs-parsers`, `candor-os` (`crates/candor-testkit/Cargo.toml:11-12`).
- `candor-fs-parsers` and `candor-rules` depend on no workspace crate.
- Dev-only: `candor-cli`, `candor-gui`, `candor-core`, `candor-elevated` and `candor-os-windows` use `candor-testkit` as a dev-dependency; `candor-core` also uses `candor-os-windows` as a Windows dev-dependency (`crates/candor-core/Cargo.toml:39`).

## Layers

1. **Applications**: `candor-cli` and `candor-gui`. `candor-elevated` is a third executable (`[[bin]]`, `crates/candor-elevated/Cargo.toml:12`) started only for privileged work.
2. **Logic**: `candor-core`. It has no UI and no OS calls (`crates/candor-core/Cargo.toml:4`).
3. **Capabilities**: `candor-os` (traits), `candor-os-windows` (implementation), `candor-fs-parsers` (byte-format parsers), `candor-rules` (rule schema and loader).
4. **Test-only**: `candor-testkit`; no production crate lists it under `[dependencies]`.

Enforced checks (run by `cargo xtask ci`, `xtask/src/ci.rs:12-31`), in `xtask/src/checks.rs`:

- `candor-core`, `candor-os` and `candor-fs-parsers` never depend, directly or transitively, on `windows` or `windows-sys` (`xtask/src/checks.rs:3-4`, `xtask/src/checks.rs:18`).
- Every crate root except `candor-os-windows` and `candor-elevated` declares `#![forbid(unsafe_code)]` (`xtask/src/checks.rs:5-6`).
- The raw-read modules never name `GENERIC_WRITE`, `FILE_GENERIC_WRITE` or `GENERIC_ALL` (`xtask/src/checks.rs:7-8`).

Workspace-wide lints (`missing_docs`, `unwrap_used`, `panic` and others set to `deny`) are in `Cargo.toml:51-70`.

## Where data lives

`candor-core` decides the data folder in `crates/candor-core/src/data_location.rs:1-30`:

| Mode | Condition | Data folder |
|---|---|---|
| Portable | `portable.marker` beside the executable | `<exe dir>\data` |
| Installed | no marker | `%LOCALAPPDATA%\Candor` |

Inside the data folder (`crates/candor-core/src/data_location.rs:7-14`):

| Path | Content |
|---|---|
| `config.toml` | Settings, schedule included. |
| `exclusions.toml` | The exclusion list. |
| `history.sqlite` | History of scans, cleanups, restores and quarantine purges. |
| `audit\*.jsonl` | The hash-chained audit log. |
| `logs\` | The diagnostic log. |
| `plans\`, `reports\` | Saved dry-run plans and run reports. |

- **Audit log:** one JSON line per record, one file per month, named `audit-YYYY-MM.jsonl` (`crates/candor-core/src/audit/file_sink.rs:1`, `crates/candor-core/src/audit/file_sink.rs:332`); append-only and never pruned (`crates/candor-core/src/audit.rs:1-2`).
- **Quarantined files** stay in a store on their own volume; only their record (history and audit log) follows the data folder (`crates/candor-core/src/data_location.rs:16-18`).
- The CLI flag `--data-dir DIR` overrides the default (`README.md`, "Every Phase 2 command takes `--data-dir DIR`").
- **Rule data:** `rules/`, with its own [changelog](../rules/CHANGELOG.md).
- **Frontend:** the GUI frontend (Vue 3 + TypeScript) lives in `crates/candor-gui/frontend` and is shown inside Tauri 2 (`crates/candor-gui/frontend/package.json:5`).

TODO(verify): how `candor-cli` and `candor-gui` locate and start the `candor-elevated` binary, since no Cargo edge exists from them to it (searched `crates/candor-cli/Cargo.toml`, `crates/candor-gui/Cargo.toml`).
