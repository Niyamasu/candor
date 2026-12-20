# candor-os

OS-neutral traits and types for the operating-system capabilities Candor reads. Source: `candor-os/Cargo.toml:3`.

`candor-core` holds all logic and talks to the operating system only through these traits. `candor-os-windows` implements them for Windows and `candor-testkit` implements them in memory. Source: `src/lib.rs:3-5`. The crate forbids `unsafe` code (`src/lib.rs:32`).

Every implementation must keep the safety rules: reads never change what they read, cloud placeholders are never hydrated, and nothing needs administrator rights unless a `Limitation` says so. Source: `src/lib.rs:27-29`.

## Public traits (grouped by module)

| Module | Traits | Source |
|---|---|---|
| `storage` | `VolumeSource`, `ContentReader`, `ContentHandle`, `PathProbe` | `src/storage.rs:362,387,405,429` |
| `resources` | `ResourceProbe` | `src/resources.rs:266` |
| `capability` | `CapabilityQuery` | `src/capability.rs:78` |
| `cleaning` | `KnownFolders`, `FileIdentity`, `InUseProbe`, `SyncRootProbe`, `FreeSpaceProbe`, `FileOperations`, `RecycleBin`, `OsCommandRunner`, `Elevation` | `src/cleaning.rs:66-384` |
| `startup` | `StartupStore`, `ServiceStore`, `TaskStore`, `SignatureVerifier` | `src/startup.rs:203,342,602,677` |
| `software` | `InstalledSoftware` | `src/software.rs:148` |
| `drives` | `DriveHealthSource`, `PowerSource` | `src/drives.rs:112,178` |
| `privacy` | `BrowserPageLauncher`, `RecentListsCleaner`, `SecureOverwriter` | `src/privacy.rs:21,32,57` |
| `recovery` | `RawVolumeReader`, `VolumeIdentityProbe`, `RecycleBinReader`, `ShadowCopySource`, `RecoveredFileSink`, `RecoveredFileWriter`, `ElevatedLink`, `ElevatedSessions` | `src/recovery.rs:25-289` |
| `progress` | `ProgressSink` (plus `NullProgress`, `ChannelProgress`) | `src/progress.rs:44` |
| `message` | `ToMessage` | `src/message.rs:69` |

## Shared types

`OsError` / `OsErrorKind` / `OsOperation` / `OsTarget` (`src/error.rs`), `Message` and `Limitation` (Fluent-backed values, `src/message.rs`), `WideText` (an OS string kept as exact UTF-16 units, `src/wide_text.rs`), `CancelToken` / `Cancelled` (`src/cancel.rs`). All re-exported at the crate root (`src/lib.rs:44-115`).

## Place in the workspace

- Intra-workspace dependencies: `candor-fs-parsers`. Source: `Cargo.toml:10`.
- Implemented by: `candor-os-windows` (real Windows) and `candor-testkit` (in-memory fakes). Used by: `candor-cli`, `candor-core`, `candor-elevated`, `candor-gui`. Source: grep of `crates/*/Cargo.toml`.

See [`../candor-os-windows/README.md`](../candor-os-windows/README.md) and [`../../README.md`](../../README.md).
