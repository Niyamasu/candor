# candor-cli

`candor-cli` is the command-line front end of Candor: disk and memory analysis and careful cleaning for Windows. Scans change nothing; cleaning runs only a plan you confirmed by its code, and no command asks for administrator rights unless you allow it for one command (`../../i18n/en-US/cli.ftl:6`). It is for people who run Candor from a shell or from Task Scheduler. It is not the GUI.

Paths below are relative to `crates/candor-cli/`. For the workspace, its build and its plan see [../../README.md](../../README.md), [../../docs/PLAN.md](../../docs/PLAN.md) and [../../PROGRESS.md](../../PROGRESS.md).

## Requirements

- Windows 10 or 11. Other systems print `cli-unsupported-os` and do nothing useful (`../../i18n/en-US/cli.ftl:28`; Windows-only code at `src/main.rs:65`).
- To build: the pinned Rust toolchain and the MSVC build tools (`../../README.md:22-23`).

## Install and run

The crate builds a library `candor_cli` and a binary named `candor` (`Cargo.toml:11-17`). Build from the workspace root (`../../README.md:26`):

```text
cargo build --workspace
```

Then run the binary from `target\debug\candor.exe`, for example:

```text
candor scan D:\Projects --top 10
candor --help
```

`candor` with no arguments prints help (`src/args.rs:148-149`). A scan stops cleanly on Ctrl+C and prints what it found so far, marked partial (`../../i18n/en-US/cli.ftl:7`).

TODO(verify): the release and install route for end users (searched `../../README.md`, `Cargo.toml`; see `../../docs/RELEASE.md`, not read here).

## Commands

Full flags, defaults and effects are in the [command reference](docs/cli.md). Settings are in [configuration](docs/configuration.md).

| Command | What it does | Source |
|---|---|---|
| `scan PATH\|DRIVE` | Finds what takes space under a folder or drive; read-only | `src/args.rs:160` |
| `scan --report-only --profile NAME` | The scheduled scan: reads a profile, records reports and history | `src/args.rs:201-212` |
| `resources` | Shows where memory goes and which applications use it | `src/args.rs:224` |
| `clean plan` / `clean run` | Plans a cleanup (changes nothing), then runs exactly the plan you confirmed by its code | `src/care_args.rs:337-366` |
| `clean --scheduled --plan-only` | What the scheduled-cleaning task runs: prepares a Safe-only plan | `src/care_args.rs:356-361` |
| `undo list`, `show`, `restore`, `recover` | Puts back files Candor moved to its quarantine; finishes or rolls back an interrupted session | `src/care_args.rs:388-411` |
| `quarantine purge` | Deletes quarantined items permanently, only with the purge code | `src/care_args.rs:413-425` |
| `history` | Lists past scans, cleanups, restores and purges | `src/care_args.rs:427-438` |
| `report ID` | Prints the saved report of a history record | `src/care_args.rs:440-451` |
| `exclude list`, `add`, `remove` | Manages the paths and rules Candor never cleans | `src/care_args.rs:453-469` |
| `audit verify` | Checks the audit log's hash chain | `src/care_args.rs:471-478` |
| `startup` (+ `plan`, `undo`, `run`) | Lists and plans changes to startup items | `src/system_args.rs:224-248` |
| `software` (+ `plan`, `leftovers`, `run`) | Lists installed programs; plans uninstalls and leftover cleanup | `src/system_args.rs:250-261` |
| `disks` (+ `plan`, `run`) | Reports drive health and free-space trend; plans maintenance | `src/system_args.rs:263-268` |
| `recover limits`, `recycle-bin`, `scan`, `image`, `restore` | Recovers files deleted by other means; separate from `undo` | `src/recover_args.rs:164-174` |
| `schedule show`, `apply`, `remove` | Shows or registers Candor's two Task Scheduler tasks | `src/schedule.rs:98-109` |
| `privacy list`, `open`, `plan` | Privacy cleaning; every item is off until named | `src/privacy.rs:82-99` |

Note: there is no `records` or `volume-stores` command. Files `src/care/records.rs` and `src/care/volume_stores.rs` are internal modules. TODO(verify): their role (searched the clap definitions in `src/care_args.rs`, which list no such subcommand).

## Where Candor keeps its data

The data folder is `--data-dir DIR`, else `data` beside `candor.exe` when `portable.marker` sits beside it, else `%LOCALAPPDATA%\Candor` (`src/main.rs:448-459`). See [configuration](docs/configuration.md).

## Source layout

| Path | Holds |
|---|---|
| `src/main.rs`, `src/lib.rs` | Entry point and library root |
| `src/args.rs`, `care_args.rs`, `system_args.rs`, `recover_args.rs` | The clap command definitions |
| `src/care.rs`, `src/care/`, `src/system.rs`, `src/system/`, `src/recover.rs` | Command implementations |
| `src/schedule.rs`, `src/scheduled_scan.rs`, `src/privacy.rs` | Schedule, scheduled scan, privacy |
| `src/data_dir.rs`, `src/i18n.rs` | Data folder, message loading |
| `tests/` | Integration and snapshot tests (`tests/snapshots/`) |
| `resources/` | Windows manifest and resource script (`build.rs`) |

## Tests

The crate has integration tests under `tests/` (for example `care_flow.rs`, `system_flow.rs`, `recover_restore.rs`) and `insta` snapshots (`Cargo.toml:34-36`). The workspace check is `cargo xtask ci` (`../../README.md:27`). TODO(verify): the exact command to run only this crate's tests (not run; `cargo test -p candor-cli` is the usual form but was not confirmed here).

## Changelog

TODO(verify): no `CHANGELOG.md` exists for this crate and no git tags were checked (searched `crates/candor-cli/`). Progress is tracked in [../../PROGRESS.md](../../PROGRESS.md).
