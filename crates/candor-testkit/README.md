# candor-testkit

**Test-only support, never shipped.** The `Sandbox` guard, temp-tree builders and in-memory fakes of every `candor-os` trait. Source: `candor-testkit/Cargo.toml:3`, `src/lib.rs:1`.

Other crates use it from tests (for example `candor-os-windows` and `candor-elevated` list it under `[dev-dependencies]`). Do not add it as a normal dependency of shipped code.

## Helpers

| Module / item | What it gives | Source |
|---|---|---|
| `sandbox::Sandbox`, `GuardEnv`, `Refusal`, `SandboxError`, `TEST_ROOT_VAR` | Tests create files only inside a fresh folder under `CANDOR_TEST_ROOT`; the profile, the Windows directory, the temp folder, the system drive and device paths are refused | `src/lib.rs:3-5`, `src/sandbox.rs:376,391` |
| `tree_builder::TreeBuilder`, `EntryTimes` | Builds known folders and files (sizes, content, times) inside a sandbox: `dir`, `file`, `file_filled`, `file_with`, `set_times` | `src/tree_builder.rs:30-99` |
| `fakes` (`FakeCapabilities`, `FakeContent`, `FakeProbe`, `FakeResources`, `FakeVolume`, `FakeFileSystem`, `SandboxFileOps`) | In-memory implementations of the `candor-os` traits, so core logic is tested on any OS | `src/lib.rs:7-9,26-30`; `src/fakes/` |
| `golden::GoldenTree`, `GoldenEntry`, `BuiltTree`, `resolve_golden_path` | The `rules/tests/<rule-id>/tree.toml` golden-tree format: `load`, `build` | `src/lib.rs:10`, `src/golden.rs:43,160,189,223` |
| `images`, `browser_profiles` | Image and browser-profile fixtures (FAT/exFAT via `fatfs`) | `src/lib.rs:15,18` |
| `windows_fixtures` | Windows-only fixtures (`#[cfg(windows)]`) | `src/lib.rs:21` |

TODO(verify): the exact contents of `images` and `browser_profiles` (searched `src/lib.rs` only; names inferred from module names).

## Place in the workspace

- Intra-workspace dependencies: `candor-fs-parsers`, `candor-os`. Source: `Cargo.toml:10-11`.
- Used (as dev-dependency) by: `candor-cli`, `candor-core`, `candor-elevated`, `candor-gui`, `candor-os-windows`. Source: grep of `crates/*/Cargo.toml`.

See [`../candor-os/README.md`](../candor-os/README.md).
