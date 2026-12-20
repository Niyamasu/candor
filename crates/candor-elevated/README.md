# candor-elevated

The one-shot elevated helper: one size-limited request over a private named pipe, guards re-checked, one operation, exit. Source: `candor-elevated/Cargo.toml:3`.

## How it is invoked

- The crate builds a library and a separate helper binary, `candor-elevated` (`src/main.rs`, `Cargo.toml:14-17`). `main` collects the arguments and exits with `HelperExit::code()`. Source: `src/main.rs:9-15`.
- Candor starts it through UAC (`ShellExecuteExW`, verb `runas`) for one named operation that needs administrator rights, after showing the operation and its reason. Source: `src/lib.rs:3-5`.
- Command line: exactly `--pipe <name>` (`PIPE_SWITCH`, `parse_args`). Source: `src/lib.rs:38,98`.
- The binary embeds a `requireAdministrator` manifest via `build.rs` (`resources/candor-elevated.manifest`), so the binary has no unit tests; it is tested through the library and `tests/`. Source: `Cargo.toml:9-13`, `build.rs`. TODO(verify): the manifest's exact `requestedExecutionLevel` (searched the `Cargo.toml` comment only).

## What one run does

Connects to the private pipe accepting only its parent as server, reads one size-limited request, re-checks every guard itself (catalogue, handler table, exclusion list reloaded from disk, protected-path policy, file key by handle), performs that one operation, writes one response and exits. Without a request it does nothing. Source: `src/lib.rs:5-8`.

Exit codes (`HelperExit::code`): 0 answered, 1 failed, 2 usage, 3 wrong server. Source: `src/lib.rs:56-64`.

## Operations exposed (Windows only)

| Module | Operation | Source |
|---|---|---|
| `session` | `run`, `serve`, `machine_parts`, `load_exclusions`: the request loop and guard setup | `src/session.rs:191,221,327,353` |
| `shadow` | Volume Shadow Copy `serve_list` and `serve_copy` (rule id `recover-shadow-copy`) | `src/shadow.rs:41,60,71` |
| `mft_serve` | Serves NTFS MFT records (`serve`, `stream_records`, `record_entries`) | `src/mft_serve.rs:103,214,409` |
| `blocks` | Serves raw block reads (`serve`, `serve_reads`) | `src/blocks.rs:75,183` |
| `streams` | Alternate data streams | `src/streams.rs` |
| `watch` | `SessionWatch`, `WatchEnd` (session lifetime watcher; not Windows-gated) | `src/watch.rs:44,55` |

TODO(verify): the full list of request kinds (searched `src/lib.rs`; the catalogue lives in `candor-core`/`candor-os` types such as `ElevatedSessions`).

Shared helpers: `HelperArgs`, `ArgsError`, `HelperExit`, `render` (en-US Fluent messages). Source: `src/lib.rs:41-119`.

## Safety

The crate has `#![forbid(unsafe_code)]`; all Win32 code lives in `candor-os-windows`. Source: `src/lib.rs:10`.

## Place in the workspace

- Intra-workspace dependencies: `candor-core`, `candor-fs-parsers`, `candor-os`, and on Windows `candor-os-windows`; dev: `candor-testkit`. Source: `Cargo.toml:21-30,38,41`.
- Used by: no other crate depends on it as a library; it is launched as a process. Source: grep of `crates/*/Cargo.toml`.

See [`../candor-os-windows/README.md`](../candor-os-windows/README.md) and [`../../README.md`](../../README.md).
