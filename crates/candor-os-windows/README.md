# candor-os-windows

Windows implementation of the `candor-os` traits. Source: `candor-os-windows/Cargo.toml:3`.

## Trait to implementation

`candor-os` defines the traits; this crate provides the Windows types that implement them. Source: `src/lib.rs:1`, `Cargo.toml:10`.

| `candor-os` trait | Implementation here | Source |
|---|---|---|
| `ContentReader`, `ContentHandle` | `WindowsContentReader`, `WindowsContentHandle` | `src/content.rs:50,96` |
| `PathProbe` | `WindowsPathProbe` | `src/probe.rs:28` |
| `ResourceProbe`, `CapabilityQuery` | `WindowsResourceProbe` | `src/resources.rs:93,124` |
| `KnownFolders` | `WindowsKnownFolders` | `src/known_folders.rs:36` |
| `FileIdentity` | `WindowsFileIdentity` | `src/identity.rs:54` |
| `InUseProbe` | `WindowsInUse` | `src/in_use.rs:42` |
| `FreeSpaceProbe` | `WindowsFreeSpace` | `src/free_space.rs:45` |
| `FileOperations` | `WindowsFileOperations` | `src/file_ops.rs:86` |
| `RecycleBin` | `WindowsRecycleBin` | `src/recycle.rs:60` |
| `OsCommandRunner` | `WindowsCommandRunner` | `src/command_runner.rs:94` |
| `Elevation`, `ElevatedSessions` | `WindowsElevation` (and `PipeLink` for `ElevatedLink`) | `src/elevation.rs:125,150,211` |
| `StartupStore` | `WindowsStartupStore` | `src/startup.rs:440` |
| `ServiceStore` | `WindowsServiceStore` | `src/services_config.rs:128` |
| `SignatureVerifier` | `WindowsSignatureVerifier` | `src/signature.rs:98` |
| `DriveHealthSource`, `PowerSource` | `WindowsDriveHealth`, `WindowsPowerSource` | `src/drives.rs:177`, `src/power.rs:77` |
| `RawVolumeReader`, `BlockSource` | `WindowsRawVolumeReader`, `ImageFile`, `RawVolume` | `src/image_file.rs:33,56`, `src/raw_volume.rs:61` |
| `RecycleBinReader` | `WindowsRecycleBinReader` | `src/recycle_listing.rs:94` |
| `ShadowCopySource` | `WindowsShadowCopies` | `src/shadow_copies.rs:320` |
| `RecoveredFileWriter`, `RecoveredFileSink` | `WindowsRecoveredFiles`, `RecoveredFile` | `src/recovered_files.rs:27,66` |
| `BrowserPageLauncher`, `RecentListsCleaner`, `SecureOverwriter` | `WindowsBrowserPageLauncher`, `WindowsRecentListsCleaner`, `WindowsSecureOverwriter` | `src/privacy.rs:168,209,245` |

Free functions also exposed include `volumes::list_volumes` (`src/volumes.rs:62`) and `processes::list_processes` (`src/processes.rs:103`). TODO(verify): `InstalledSoftware` and `TaskStore` implementors (searched `impl ... for` in `src/*.rs`; none matched that pattern, so they may use a different shape in `software.rs` and `tasks.rs`).

## Constraints

- Every module is compiled on Windows only (`#[cfg(windows)]`), so the OS-neutral crates still build elsewhere. Source: `src/lib.rs:17`.
- One of two crates allowed to contain `unsafe` (the other is `candor-elevated`); each block carries a `// SAFETY:` comment. Source: `src/lib.rs:3-5`.
- Read-only and no administrator rights; an operation needing elevation is reported as a `Limitation`. Source: `src/lib.rs:8-10`. Elevated work is done by [`candor-elevated`](../candor-elevated/README.md).

## Place in the workspace

- Intra-workspace dependencies: `candor-os`; dev: `candor-testkit`. Source: `Cargo.toml:10,89`.
- Used by: `candor-cli`, `candor-core`, `candor-elevated` (Windows only), `candor-gui`. Source: grep of `crates/*/Cargo.toml`.

See also [`../candor-os/README.md`](../candor-os/README.md).
