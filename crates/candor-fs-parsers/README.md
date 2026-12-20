# candor-fs-parsers

Pure, bounds-checked parsers of on-disk, registry and IOCTL byte formats. No OS calls. Source: `candor-fs-parsers/Cargo.toml:3`.

The crate reads untrusted bytes, forbids `unsafe` code and is fuzzed without a disk (`src/lib.rs:3-4`, `src/lib.rs:18`).
TODO(verify): the `fuzz/` folder the doc comment mentions (searched `crates/candor-fs-parsers` listing; no `fuzz/` there).

## Formats parsed

| Module | Format | Source |
|---|---|---|
| `lnk` | Windows shortcut (`.lnk`) files | `src/lib.rs:4`, `src/lib.rs:41` |
| `startup_approved` | `StartupApproved` registry values | `src/lib.rs:5-6` |
| `command_line` | Command lines | `src/lib.rs:6` |
| `userassist` | UserAssist registry values | `src/lib.rs:7` |
| `browser_ext` | Browser extension JSON | `src/lib.rs:7` |
| `nvme_health` | NVMe health log | `src/lib.rs:8` |
| `ata_smart` | ATA S.M.A.R.T. tables | `src/lib.rs:8` |
| `battery` | `BATTERY_INFORMATION` | `src/lib.rs:9` |
| `ntfs` | NTFS MFT (wraps the `mft` crate) | `src/lib.rs:12-13` |
| `fat`, `exfat` | FAT32 and exFAT | `src/lib.rs:13-14` |
| `recycle` | Recycle Bin `$I` records | `src/lib.rs:14` |
| `carve` | File-signature carving validators | `src/lib.rs:14-15` |

## Entry points

- Every parser fails with `FormatError` (`format_error::FormatError`, re-exported at the crate root). Source: `src/lib.rs:36`.
- `block::BlockSource` is the read-only byte source every recovery parser reads through; `extent::ByteExtent` describes a byte range. Source: `src/lib.rs:11`.
- The per-module entry functions are listed in each module's rustdoc. TODO(verify): full per-function signatures (searched `src/lib.rs`; they live in the module files).

## Place in the workspace

- Intra-workspace dependencies: none; external: `crc32fast`, `mft`, `serde`, `serde_json`, `thiserror`. Source: `Cargo.toml:10-15`.
- Used by: `candor-core`, `candor-elevated`, `candor-os`, `candor-testkit`. Source: grep of `crates/*/Cargo.toml`.

See also [`../../README.md`](../../README.md).
