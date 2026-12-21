# Candor progress

## Phase 1: storage analysis (A) and live resources (C), read-only, command line

**Status: built and verified; waiting for your approval.** Every gate of `cargo xtask ci` passes
locally. Two "done when" items stay with you: the visual Task Manager comparison and approving the
phase (see "What you should check by hand").

Measured numbers come from the files under the session scratchpad
`phase1-results/` (budget-ci.md, os-storage.md, os-resources.md, cli.md, verify-gates.md, fix.md),
each with the command that produced it. All were measured on 2026-12-19 on the development machine
(Windows 11 Pro, pt-BR, 34,029,125,632 bytes of RAM, Rust 1.100.1).

### What was built

- **Workspace** (`Cargo.toml`, edition 2024, `rust-toolchain.toml`, `[workspace.lints]`,
  `clippy.toml`, `rustfmt.toml`, `deny.toml`): `candor-core`, `candor-os`, `candor-os-windows`,
  `candor-fs-parsers`, `candor-testkit`, `candor-cli`, `candor-elevated` (Phase 1: prints a
  limitation and exits 2), `candor-rules` and `candor-gui` (placeholders), `xtask`, `fuzz`.
  `#![forbid(unsafe_code)]` in every crate except `candor-os-windows`; `candor-elevated` forbids it
  too until Phase 4 needs it.
- **Area A**: the Windows walker (`VolumeSource`, `ContentReader`, `PathProbe`), the `ScanTree`
  arena (56-byte `Node`, asserted), analyses A1-A6 (space per drive, folder and type; largest items;
  old files by last-write time; opt-in duplicates with a 1 MiB default minimum; empty folders;
  broken shortcuts parsed without `IShellLink::Resolve`), hard-link, reparse-point, long-path and
  cloud-placeholder rules, the issue list, cancel, progress and background priority.
- **Area C**: `ResourceProbe` and its Windows implementation (Toolhelp, process counters, PDH
  fallback, system totals, memory lists, GPU counters, services, connections), reconciliation,
  grouping into applications, the bounded sampler and the Theil-Sen "keeps growing" flag, and
  plain-language explanations in `i18n/en-US/*.ftl`.
- **CLI** `candor.exe`: `candor scan` and `candor resources` (`--watch`, `--json`, `--self-cost`,
  `--samples`), text and JSON (`schema_version` 1). The manifest says `asInvoker`.
- **Tooling**: `cargo xtask ci` (format, dependency direction, unsafe policy, clippy -D warnings,
  nextest plus doctests, rustdoc -D warnings, cargo-deny), `cargo xtask budget`,
  `cargo xtask fuzz` (Docker, Linux), `ci/azure-pipelines.yml`, `docs/DEPENDENCIES.md`,
  `.config/nextest.toml` (the child-process and self-cost tests run one at a time).
- **Not built** (deferred by the approved defaults): the fast MFT scan (A10) moves to Phase 4.

### Test results (final `cargo xtask ci`, log D:\Rust\logs\fix-ci.log)

- `Summary [  29.388s] 310 tests run: 310 passed, 1 skipped` (the skipped test is the job-limits
  child body, run by its parent test). The run happened while the fuzz smoke ran in parallel.
- By kind, from the per-binary counts of that run:
  - unit (in-crate `#[cfg(test)]`): 236 (core 81, os-windows 65, testkit 23, cli 20,
    fs-parsers 18, os 16, xtask 10, gui 2, elevated 1);
  - integration (`tests/`): 74, of which property tests 11 (resources_properties 7,
    storage_properties 4), snapshot tests 9 in `cli_snapshots` (7 insta snapshots: scan text,
    scan JSON, cancelled scan, resources text, resources JSON, limitations text and JSON),
    temp-tree tests 20 (storage_walk 14, storage_content 6), child-process tests 6, real-binary 3,
    manifest 2, sandbox guard 5, resources engine 11, system resources 7;
  - doctests: every crate "ok. 0 passed; 0 failed".
- Format, "dependency direction: ok", "unsafe policy: ok", clippy -D warnings, rustdoc -D warnings
  and "advisories ok, bans ok, licenses ok, sources ok" all passed; the run ended with
  "ci: every gate passed".
- `cargo xtask ci` now fails on a CI build (`CI=true` or `TF_BUILD`) when cargo-deny is missing or
  `CANDOR_TEST_ROOT` is unset; locally it lists such a gap as SKIPPED instead of "every gate passed".

### Fuzz results (`cargo xtask fuzz --seconds 60`, Docker, log D:\Rust\logs\fix-fuzz.log)

Exit 0, no crash: gpu_instance "Done 8818028 runs in 61 second(s)", lnk
"Done 5609915 runs in 61 second(s)". The CI pipeline's fuzz job runs the same targets on Linux.

The verifier's earlier run: gpu_instance "Done 9804982 runs in 61 second(s)", lnk
"Done 5959754 runs in 61 second(s)", no crashes.

### Measured numbers

**Budgets** (set from the first measurement, `xtask/src/budget.rs`; rule: the larger of runs A
and B, memory x1.5 rounded up to 16 MiB, CPU x2):

| run | peak working set | peak commit | CPU | measured (run B) |
|---|---|---|---|---|
| synthetic (2,000,000 entries, fake enumerator) | 528 MiB | 560 MiB | 5,000 ms | WS 365,776,896 B, commit 381,624,320 B, CPU 1,234 ms |
| on-disk (100,000 files under CANDOR_TEST_ROOT) | 80 MiB | 80 MiB | 750 ms | WS 47,828,992 B, commit 47,169,536 B, CPU 218 ms |
| sampler (20 samples) | 48 MiB | 32 MiB | 10,000 ms; mean 350,000 us per sample | WS 24,653,824 B, commit 21,135,360 B, CPU 4,625 ms, mean 155,427 us |

`cargo xtask budget` passed ("budget: all runs within budget") with the first draft budgets; the
final set only loosened two limits and was not re-run.

**Self-cost**: sampler CPU per sample 77.3 ms (645 processes) to 155.4 ms (814 processes) after a
first sample of 0.8-1.7 s (it opens the PDH queries), about 3.9-7.8% of one core at a 2 s interval;
ring-buffer bound 12,557,856 bytes. The verifier's `candor resources --self-cost` run (debug build):
peak working set 25.91 MB, commit 19.39 MB, CPU 1.58 s (2.6%), within the sampler budget of
48/32 MiB.

**WOF allocated size (resolves the plan's WOF question)**: WOF-compressed files are listed without
the reparse attribute or tag and with `AllocationSize` 0. `GetCompressedFileSizeW` gives the real
size (a 2,097,152-byte `compact /exe:xpress4k` file: listed 0, real 139,264). The walker asks
`GetCompressedFileSizeW` for compressed, sparse or WOF-tagged files and any file whose listed
allocation is below its length; links never qualify. Walker test results: plain 2,097,152,
NTFS-compressed 131,072, WOF 139,264, sparse (3 of 4 MiB deallocated) 1,048,576. Whether this
equals Explorer's "Size on disk" is not verified (manual check).

**PDH comparison (private working set)**: Candor against `Get-Counter '\Processo(*)\Conjunto de
trabalho - particular'` (pt-BR names of `\Process(*)\Working Set - Private`): over 94 processes
with a unique instance name, 70 equal to the byte, median absolute difference 0 bytes, largest
20,164,608 bytes (a process changing between two reads about 1 s apart).

**Memory reconciliation on this machine** (`candor resources --samples 3 --json`, after the fix):
lines sum exactly to 34,029,125,632 bytes, no error. One run: Available 5,056,770,048; modified
list 183,734,272; process private working sets 14,275,665,920; compressed store 2,061,479,936;
kernel pools (resident paged plus non-paged) 3,606,290,432; not attributed 8,845,185,024.

**Target folder**: 1,169,030,540 bytes (1.089 GiB), 4,724 files after a fresh
`cargo build --workspace --all-targets` (measured before criterion and the benches were added).
The verifier measured the full target folder later at 2,037,541,636 bytes (1.90 GiB), 9,029 files.

**MSRV: 1.88**, found from the `rust-version` of every dependency in `cargo metadata` (the highest
are sha2 0.11.3 and proptest) and clippy's `incompatible_msrv` lint, which found no newer std API in
workspace code. `[workspace.package] rust-version = "1.88"`. Not verified by building with a 1.88
toolchain (only 1.100.1 is installed).

### "(unverified)" items Phase 1 touched

- `FILE_ID_EXTD_DIR_INFO` (plan line 107): resolved. `FileIdExtdDirectoryInfo` worked on the NTFS
  test volume; `FileIdBothDirectoryInfo` stays as a fallback, tried once (not exercised here).
- WOF allocated size: resolved (above).
- No-admin junction creation (line 1361): resolved; the junction test creates one as a standard
  user. Symlinks: this user may not create them (no Developer Mode), so that test skips with a
  logged reason (stated limit).
- Standard-user read of `NtfsDisableLastAccessUpdate` (line 117): resolved; readable here
  (`0x80000002`, updates on). A plain read and a plain listing both moved the last access time, so
  the SetFileTime freeze is needed on this machine.
- Task Manager's "Memory (active private working set)" label (line 542): still a limit. Candor
  matches PDH's private working set (above); the visual comparison with Task Manager is yours.
- Cloud placeholders: no sync provider is configured here, so the cloud logic is tested with fakes
  and the cloud-only proptest (stated limit).

### Deviations from the plan

None. One rule conflict needs your decision (below).

### Open questions for you

1. **Last-access freeze needs `FILE_WRITE_ATTRIBUTES`.** Plan line 119 says each handle first calls
   `SetFileTime(0xFFFFFFFF)`, which needs `FILE_WRITE_ATTRIBUTES` on the folder and content
   handles. The safety rule says "never FILE_WRITE_*", and the `ContentReader` contract says "no
   write access of any kind". The handle never writes data or times; it only stops the OS from
   updating last access. Options: (a) keep it and reword the rule and the contract to "no write
   access except FILE_WRITE_ATTRIBUTES, used only to freeze last-access"; (b) drop it, and accept
   that a scan updates last-access times on this machine (measured). Nothing was changed.
2. **CLI error details are still English.** Reconciliation failures now go through Fluent
   (`resources-reconcile-*`) with a stable JSON `error_code`. A command-ending failure still prints
   `cli-error` with the OS or core error's English `Display` text as `{ $detail }`, and the drive
   list limitation passes the OS error text the same way. Mapping every `OsError`/`CoreError`
   variant to message ids is a larger change; say if you want it in Phase 1 or Phase 2.
3. **Unknown allocated size.** When a listing reports no allocated size, a file is charged its
   logical size (documented in `node_data`); cloud-only files are never read. The reviewer asked for
   0 plus "size incomplete" instead. That changes the totals shown, so it waits for your choice.

### What you should check by hand

- Open Task Manager, Details tab, add the "Memory (active private working set)" column, run
  `candor resources` in a terminal, and compare a few processes (they move between reads, so expect
  small differences).
- Run `candor scan D:\` (or any folder of yours) from a normal, non-elevated terminal: it only
  reads, never asks for administrator rights, and reports unreadable paths instead of skipping
  them. Optionally compare a WOF-compressed file's size with Explorer's "Size on disk".

## Phase 2: Cleaning (B) with dry run, quarantine, undo, history and logs (I, J)

**Status: built and verified; waiting for your approval.** Every gate of `cargo xtask ci` passes
locally. Two "done when" items stay with you: the checks by hand below and approving the phase.

Measured numbers come from the files under the session scratchpad `phase2-results/` (close.md,
verify-gates.md, fix-core.md, fix-os.md, win-files.md, win-elevated.md, quarantine.md, execute.md,
rules-history.md, integrate.md), each with the command that produced it. All were measured on
2026-12-19 on the development machine, as a standard user, with every test tree under
`CANDOR_TEST_ROOT=D:\CandorTestRoot`.

### What was built

- **candor-rules and `/rules`**: the TOML rule format, the JSON schema generated with schemars
  (`rules/schema/rules.schema.json`, checked equal to the Rust model), the loader and the lint
  (missing references, Advanced without `os-command`, bad or protected roots, bad globs, reparse
  following, cloud hydration), 33 rules in `rules/windows-core.toml` with `rules/CHANGELOG.md`.
  The 10 rules that propose files or folders each have a golden tree (`rules/tests/<id>/tree.toml`);
  the 12 report-only and 11 `os-command` rules propose no files, and a test keeps the two lists equal.
- **Planning (candor-core `cleaning`)**: `CleanupPlan` with risk (Safe, Review, Advanced), size and
  reason per item, Review never pre-selected; the dry run; `ConfirmedPlan` only from a matching
  plan hash; exclusions and protected paths checked at plan time and again right before each side
  effect (a folder is walked again without following reparse points, and every file inside is
  re-checked); Restart Manager skips files in use; project markers for build folders; the
  cloud-synced deletion warning.
- **Execution and removal routes**: the Recycle Bin route (`ITransferSource::RecycleItem`), the
  per-volume quarantine store with manifest and write-ahead journal (`intent`, `moving`, `moved`,
  `committed`), restore, purge (permanent deletion only there, with its own code), recovery
  (resume or roll back), Advanced items only through the fixed OS-command catalogue (DISM,
  Disk Cleanup handlers, `Delete-DeliveryOptimizationCache`, `vssadmin`, `powercfg`), free space
  before and after on every touched volume, `ExecutionSummary.plan_hash` equal to the dry run's.
- **candor-elevated**: the one-shot helper over the named pipe (random name, first instance,
  current-user DACL, typed operations, size cap, policy re-check and file-key match inside the
  helper, DLL search limited to System32, cancel when Candor's end of the pipe closes).
- **candor-os-windows**: known folders, identity, free space, file operations (restore of times,
  attributes, streams, owner and DACL through one verified handle), private store folders
  (refusing reparse points and foreign owners), `RecycleItem`, sync roots, the command runner in a
  kill-on-close job, token and `SeRestorePrivilege` guard, pipe, Restart Manager, elevation.
- **I and J**: tracing JSON logs with daily files; the hash-chained audit log with
  `candor audit verify`; SQLite history with migrations (a cleanup without before and after free
  space is refused); JSON and Markdown reports with `schema_version`; Limitations kept in history.
- **CLI**: `candor clean plan|run`, `candor undo list|show|restore|recover`,
  `candor quarantine purge`, `candor history`, `candor report`, `candor exclude`,
  `candor audit verify`. Every message, error text included, comes from the Fluent files; no
  default command asks for administrator rights (`--allow-admin` is an explicit opt-in).
- **Closing change**: `candor undo recover SESSION --resume | --roll-back` (plan line 411: "an
  unfinished session offers resume or roll back"). `undo list` marks an interrupted session and
  names both commands. Roll back puts every moved item back. Resume finishes the steps already
  started and closes the session; items the run never reached are left in place (see "Needs
  your decision", 5). Each recovery is audited and kept in history (new kind `recovery`) with free
  space before and after.
- **CI** (`ci/azure-pipelines.yml`): lint (with rule-file schema validation), test, deny, fuzz
  (every target, `rule_loader` added), elevated, and the opt-in vm job (real DISM, Disk Cleanup
  under a test `StateFlags4277` profile written before and removed after).

### Test results (final `cargo xtask ci`, log D:\Rust\logs\p2-close-ci.log)

- `Summary [  32.690s] 675 tests run: 675 passed, 6 skipped` (the skipped ones are child-process
  bodies run by their parent tests and opt-in VM tests).
- By kind, from the per-binary counts of that run:
  - unit (in-crate `#[cfg(test)]`): 421 (core 161, os-windows 109, cli 35, testkit 33, rules 28,
    os 19, fs-parsers 18, xtask 12, elevated 4, gui 2);
  - integration (`tests/`): 254 in 38 binaries, among them property tests (cleaning_properties 3,
    quarantine_props 1 with 192 cases, resources_properties 7, storage_properties 4), golden trees
    (cleaning_golden 2, over the 10 trees), snapshot tests (cli_snapshots 9, plan_text 3,
    cleaning_report 3, execute_report 4), the kill test (quarantine_kill 2), the restore round trip
    (cleaning_file_ops 14), the elevated helper IPC (elevated_session 10, elevation_pipe 9,
    elevation_handler 16), history (history_store 8), audit (audit_file_sink 9), the CLI flow on a
    sandbox store (care_flow 6, including the three `undo recover` tests);
  - doctests: 8 x "test result: ok. 0 passed; 0 failed".
- "format", "dependency direction: ok", "unsafe policy: ok", "dependency table: ok", "rule-file
  schema: ok", clippy -D warnings, rustdoc -D warnings and "advisories ok, bans ok, licenses ok,
  sources ok" all passed; the run ended with "ci: every gate passed".
- Insta: 14 `.snap` files (plan text x3, cleaning report JSON + Markdown, execution report JSON +
  Markdown, CLI snapshots), run with `INSTA_UPDATE=no`, no `.snap.new` left.

### Fuzz results (`cargo xtask fuzz --seconds 60`, Docker rust:1, log D:\Rust\logs\p2-close-fuzz.log)

Exit 0, no crash, `fuzz/artifacts/` empty, 302 s wall: gpu_instance "Done 8126972 runs in 61
second(s)", lnk "Done 5246854 runs in 61 second(s)", rule_loader (new in Phase 2) "Done 11963 runs
in 61 second(s)". The gates verifier's earlier run: gpu_instance 10,366,482, lnk 6,376,513,
rule_loader 27,285 runs in 61 s each, no crash. The CI fuzz job runs every target on Linux.

### Measured numbers

| What | Value | Command or test |
|---|---|---|
| Restore round trip on NTFS (D:) | identical SHA-256, times, attributes 0x21, 1 stream (`:Zone.Identifier`), SDDL of 181 chars, owner applied | `file_ops_restore_round_trip_is_bit_exact` (win-files.md) |
| `RecycleItem` on a sandbox file | Recycle Bin items on D: 2 -> 3; the file left its path; nothing deleted permanently | `recycle_item_sends_a_sandbox_file_to_the_bin` (win-files.md) |
| Kill test (17 journal steps x resume and roll back = 34 killed children) | PASS; 17.9 s in the final run, 205.6 s and 286.0 s in earlier runs | `quarantine_kill::every_kill_point_resumes_and_rolls_back_consistently` (close.md, quarantine.md, verify-gates.md) |
| Cost of one killed child vs a normal one | 7,055 ms (exit 0xC0000409, `__fastfail`) vs 236 ms | `Measure-Command` on the kill-test child (quarantine.md) |
| Quarantine property test | 192 cases of up to 24 operations, 0.58 s alone | `cargo nextest run -p candor-core --test quarantine_props` (quarantine.md) |
| Disk Cleanup handlers on this PC | 32 keys under VolumeCaches; the 7 the catalogue may select are present ("System error dump files" is two keys here; the rule maps to "System error memory dump files") | `reg query "HKLM\...\Explorer\VolumeCaches"`, read-only (win-elevated.md) |
| Pipe DACL | protected, exactly one ACE for the current user; a second instance of the name fails with ACCESS_DENIED | `pipe_dacl_holds_only_the_current_user_sid`, `pipe_second_instance_with_the_same_name_fails` |
| Cancel of an OS command | the command and its own child end in 0.304 s | `command_runner_cancel_also_ends_the_childs_own_children` (fix-os.md) |
| Real `candor.exe`, dry-run and read-only forms on a sandbox | `clean plan` 142 ms, `clean run --dry-run` 76 ms ("20480 bytes go to quarantine on the same drive: 0 bytes are freed until you purge"), wrong code refused (exit 1), dry run after `exclude add` shows "Would be skipped now", `audit verify` "intact (0 records checked)"; both files still in place | verify-gates.md table |
| Rules | 33 rules, 10 golden trees | `rules/windows-core.toml`, `rules/tests/` |

### "(unverified)" items Phase 2 touched

- `RecycleItem` sends to the Recycle Bin and does not delete permanently: **resolved** (measured
  above).
- `IFileOperation::DeleteItem` may delete permanently (network share): **(unverified)**; opt-in VM
  tests `recycle_delete_item_deletes_share_files_permanently_vm` and
  `recycle_item_on_a_share_fails_and_keeps_the_file_vm` (`CANDOR_VM_TESTS=1`, `CANDOR_VM_SHARE_DIR`).
- Admin need of `powercfg /hibernate off`: **(unverified)**; no read-only probe exists. Opt-in VM
  test `elevation_powercfg_hibernate_off_needs_administrator_rights`, run unelevated.
- Disk Cleanup handler names: **resolved** for this PC (above).
- Still limits: the `/DEPENDENTLOADFLAG` field in the built helper (the link passed); the
  elevated helper seeing Candor as its parent process; `SeRestorePrivilege`, owner and SACL
  restore under elevation; HKLM VolumeCaches opened with narrowed rights (admin only); the cloud
  path on a real sync root (D: has no Cloud Files filter, so sync roots are tested with fakes); the
  cross-volume refusal (this PC has no second non-system volume); the release and maintenance
  columns of the 8 new rows in `docs/DEPENDENCIES.md`; the audit append latency with `sync_all`;
  a real (non-dry) `clean run` through `candor.exe` on this PC (its store would be created at the
  D: drive root, outside the sandbox; the same flow runs in-process on a sandbox store in
  `care_flow.rs`).

### Deviations from the plan

None in behaviour. Choices inside the plan: plans are saved as `<data>\plans\<id>.json` and
`clean run` confirms them by id plus code; permanent deletion is offered only as
`quarantine purge` with its own code; `--allow-admin` is required before any item may start the
elevated helper; a per-crate license exception (borrow-or-share, MIT-0) in `deny.toml`; history
kind `recovery` for `undo recover`.

### Needs your decision

1. **Quarantine store volume.** The store is at the root of the items' drive
   (`<drive>\.candor-quarantine`), one store per volume. Keep the drive root, or another place?
2. **Windows build number.** No build probe exists yet, so the CLI passes `os_build: None` and no
   rule is left out for `min_build`.
3. **Plan id from time.** Plan ids are `plan-<100 ns ticks hex>`; acceptable, or a random id?
4. **Rename and delete by path or by handle.** The file key is checked through a handle, then
   `MoveFileExW` / `DeleteFileW` act by path, leaving a short window between check and act. Acting on
   the verified handle (`FileRenameInfoEx`, `FileDispositionInfoEx`) closes it; it changes the
   OS-layer contract, so it waits for you.
5. **Resume and items the run never reached.** `undo recover --resume` never moves an item the
   interrupted run had not reached (the executor's full checks need the plan item); it reports
   them, and a new plan picks them up. Keep, or re-run the full checks from the saved plan and move
   them?
6. **Phase-1 internal error enums.** `LnkError` (candor-fs-parsers, which must not depend on
   candor-os), `GpuInstanceError`, `TrendError`, `ReconcileError`, `TreeError` and the helper's
   `LoadError` have no `ToMessage` of their own; none is printed (they become issues, CoreError or
   Fluent-mapped text). Add one each anyway?
7. Phase 1's open question 2 (English error details) is resolved by this phase: every printed
   error goes through its Fluent message. Questions 1 and 3 of Phase 1 still wait for you.

### What you should check by hand

- In a normal, non-elevated terminal: `candor clean plan --rule win.user-temp`, then
  `candor clean run --plan <id> --confirm <code> --dry-run`; read the items, sizes, reasons and the
  "0 bytes are freed until you purge" line. If you agree, run it without `--dry-run`, then
  `candor undo list`, `candor undo restore <session>` and `candor history`.
- `candor audit verify` after that run.
- Optionally, `candor quarantine purge <session>` shows the purge plan and its code; only the
  second call with `--confirm` deletes.

### What runs only in the opt-in VM job

Real DISM (`/AnalyzeComponentStore`, `/StartComponentCleanup`) and Disk Cleanup runs under the
test StateFlags profile; the `DeleteItem` share test; the `powercfg /hibernate off` admin test;
owner and SACL restore under elevation; real elevated helper runs (UAC). Nothing of this ran on
this PC.

## Phase 3: Startup and background (D), installed software (E), disk health (F)

**Status: built and verified; waiting for your approval.** Every gate of `cargo xtask ci` passes
locally. Two "done when" items stay with you: the Task Manager check by hand (Windows 10 and
Windows 11) and approving the phase.

Measured numbers come from the files under the session scratchpad `phase3-results/` (close.md,
verify-gates.md, fix-core.md, fix-os.md, integrate.md, care-exec.md, contract.md,
core-software-disks.md, core-startup.md, os-software-drives.md, os-startup.md, parsers-admin.md),
each with the command that produced it. All were measured on 2026-12-19 on the development machine
(Windows 11 Pro 10.0.26300), as a standard user (UAC-filtered token, not elevated), with every test
tree under `CANDOR_TEST_ROOT=D:\CandorTestRoot`.

### What was built

- **candor-fs-parsers**: StartupApproved decode and encode (`startup_approved`; Enabled only for
  0x02 or 0x06 with a zero tail, 0x03 plus FILETIME Disabled, anything else Unknown and never
  written), `command_line` (UninstallString and `msiexec /x {ProductCode}`), `userassist` (ROT13
  and the Count value), `nvme_health` (health log page fields), `ata_smart`, `battery`
  (`BATTERY_INFORMATION`, 36 bytes), `browser_ext` (extension JSON, read-only). Each has a fuzz
  target.
- **candor-os traits and Windows implementations** (candor-os-windows): `StartupStore` (Run and
  RunOnce, Startup folders, StartupApproved, writes limited to HKCU user scope or a
  `HKCU\Software\CandorTest\` key), `TaskStore` (Task Scheduler 2.0 COM, hidden tasks listed,
  create and delete only under `\CandorTest\`), `ServiceStore` (listing read-only; start-type
  change refuses drivers, non-Win32 services and Boot/System start types), `SignatureVerifier`
  (WinVerifyTrust, revocation off, result "not checked", last-access frozen),
  `InstalledSoftware` (Uninstall keys native, WOW6432Node and HKCU, MSI, AppX; uninstall only
  through the program's own `.exe` UninstallString or `System32\msiexec.exe /x {ProductCode}`),
  `DriveHealthSource` (bus, media, TRIM, NVMe health log, temperature, ATA SMART), `PowerSource`
  (battery through SetupDi and `IOCTL_BATTERY_QUERY_INFORMATION`, AC state), boot events for the
  elevated helper. Fakes for every trait in candor-testkit.
- **candor-core**: `startup` (inventory with publisher and the D.4 risk table, disable and enable
  plans with the exact previous raw value, undo with drift detection, boot-time comparison from
  the elevated helper), `software` (merged inventory, reported and measured size, UserAssist last
  use labelled approximate, uninstall plans, the leftover heuristic routed to a Phase 2 cleanup
  plan with Review risk only), `disks` (drives, NVMe health, battery wear, BitLocker report only,
  TRIM setting from `fsutil`, free-space samples and a "days until full" trend only with enough
  samples and a good fit, Optimize-Volume `-ReTrim`/`-Defrag` and `chkdsk /scan` plans), `care`
  (one confirmed-plan executor for the three areas: plan hash and code, dry run, history record
  before each change, reconcile of pending records, restore point offered at most once per 24 h
  and run before any Advanced item, free space before and after, outcomes such as `Drifted`,
  `NotVerified`, `UninstallerFailed`, `ToolFailed`, `Stopped`), and the elevated-helper operations
  for service start types, task states, boot events and the OS-command catalogue. Reports carry
  `schema_version`.

- CLI (crates/candor-cli): `candor startup [--json] [--boot-history --allow-admin]`, `startup plan (--disable|--enable) --id ID...`, `startup undo [--change N]...`, `software [--json]`, `software plan --id ID...`, `software leftovers` (a Phase 2 cleanup plan, run with `candor clean run`), `disks [--json]` (also stores free-space samples), `disks plan`, and `startup|software|disks run --plan ID --confirm CODE [--item N]... [--dry-run] [--allow-admin] [--restore-point|--no-restore-point]`. An offered restore point needs an explicit answer. All text through cli.ftl.
- **CI** (`ci/azure-pipelines.yml`): the test job adds a real-OS step with
  `CANDOR_REAL_OS_TESTS=1` for `p3_startup_real_os` and `p3_software_drives_real_os`; the
  elevated job adds `binary(p3_admin_readers)` (boot history, service queries) with the same
  variable; the fuzz job runs every target in `fuzz/fuzz_targets`, the 7 new ones included; lint
  and deny cover the new code unchanged.

### Test results (final `cargo xtask ci`, log D:\Rust\logs\p3-close-ci.log)

- `Summary [ 142.746s] 970 tests run: 970 passed (1 slow), 6 skipped` (the skipped ones are
  child-process bodies run by their parent tests and opt-in VM tests).
- By kind, counted from the 970 PASS lines of that run:
  - unit (in-crate `#[cfg(test)]`): 590 (core 216, os-windows 186, fs-parsers 48, cli 35,
    testkit 35, rules 28, os 24, xtask 12, elevated 4, gui 2);
  - integration (`tests/`): 380, among them the Phase 3 binaries p3_care_executor 23 (2
    proptest properties), p3_disks 20, p3_software 12 (the leftover property, 64 cases),
    p3_startup 12, p3_care_elevation 11, p3_startup_props 3 (128 cases each), p3_startup_report 1,
    p3_parsers 9 (round-trip properties), CLI system_flow 12 (disable -> run -> history -> undo
    restores the exact bytes; wrong code and dry run change nothing; restore-point answer
    required; no admin without `--allow-admin`; 5 CLI text snapshots), and the real-OS binaries
    p3_startup_real_os 5, p3_admin_readers 7, p3_software_drives_real_os 9 (their bodies return
    early without `CANDOR_REAL_OS_TESTS=1`);
  - doctests: 8 x "test result: ok. 0 passed; 0 failed".
- "format", "dependency direction: ok", "unsafe policy: ok", "dependency table: ok", "rule-file
  schema: ok", clippy -D warnings, rustdoc -D warnings and "advisories ok, bans ok, licenses ok,
  sources ok" all passed; the run ended with "ci: every gate passed" (EXIT=0).
- Opt-in real-OS run after the fixes (log D:\Rust\logs\p3-close-realos.log):
  `CANDOR_REAL_OS_TESTS=1 cargo nextest run -p candor-os-windows -E 'binary(p3_startup_real_os) |
  binary(p3_admin_readers) | binary(p3_software_drives_real_os)'` -> "21 tests run: 21 passed, 0
  skipped". Afterwards `HKCU\Software\CandorTest` does not exist and `schtasks /query /tn
  \CandorTest\` answers "cannot find the file specified".
- Insta: 8 Phase 3 `.snap` files (startup, software and disk report JSON in core; startup,
  software and disks CLI text, empty and populated), run with `INSTA_UPDATE=no`, no `.snap.new`.
- `grep -rn CONTRACT-STUB crates xtask` finds nothing; the `allow(dead_code)` pair in
  `history/store.rs` is gone.

### Fuzz results (`cargo xtask fuzz --seconds 60`, Docker rust:1, log D:\Rust\logs\p3-close-fuzz.log)

Exit 0, no crash, `fuzz/artifacts/` holds 0 files, 777 s wall. Runs in 61 s each: startup_approved
27,176,553; battery_information 26,163,615; nvme_health_log 20,396,784; userassist 12,785,733;
gpu_instance 11,990,935; ata_smart 8,342,692; lnk 8,321,122; command_line 1,903,883;
browser_extensions 1,738,522; rule_loader 48,885. The gates verifier's earlier run (log
D:\Rust\logs\p3-verify-fuzz.log) also ended without a crash on all 10 targets.

### Measured numbers

| What | Value | Command or test |
|---|---|---|
| Real `candor.exe` (debug), sandbox data dir, single runs | `startup` 668 items, 5,210 ms; `software` 652 programs, reported 41.70 GiB, measured 107.32 GiB (485 not measured), 21,441 ms; `disks` 3 drives, 5,543 ms | close.md; `candor <cmd> --data-dir D:\CandorTestRoot\p3-close-cli` |
| Drives | 0: Micron NVMe 1 TB, health log answered (critical warning 0, spare 100%, 8% used, 73-76 C); 1: KIOXIA NVMe 256 GB, health log refused (ERROR_INVALID_FUNCTION, adapter form too), temperature 50-63 C; 2: Netac USB, not supported (error 87 treated as "not supported") | `p3_software_drives_real_os` (os-software-drives.md) |
| Battery as a standard user | designed 84,280 mWh, full charge 75,525 mWh, 9 cycles, wear 10.4% | `p3_software_drives_real_os`, `candor disks` |
| TRIM setting | NTFS DisableDeleteNotify = 1 (Windows does not send TRIM on NTFS), ReFS = 0 | `fsutil behavior query DisableDeleteNotify`, `candor disks` |
| Installed software sources | HKLM native 263 entries, WOW6432Node 291, HKCU 12; MSI 426 products (1 advertised); AppX 191 packages (55 frameworks), 5.4-5.7 s per AppX call; UserAssist 260 values under 8 GUID keys | `p3_software_drives_real_os` (os-software-drives.md) |
| Scheduled tasks | 223 tasks, 39 hidden, 0 unreadable folders, listing 689-1,126 ms | `p3_startup_real_os` (os-startup.md) |
| StartupApproved on this PC | HKCU Run 13 values (7 x 0x02, 6 x 0x03 with FILETIME), StartupFolder 2; no 0x06 and no other length seen | read-only probe (parsers-admin.md) |
| Dry runs on the real PC | `startup run --item 0 --dry-run --no-restore-point`: "nothing was changed", BDESVC still DEMAND_START; `run` without a restore-point answer, with a wrong code, or without `--item`: refused (exit 1) | verify-gates.md |
| CI gates | 970 tests, 142.7 s nextest wall | close.md |

### "(unverified)" items Phase 3 touched

- Where HKLM entries keep their approval value: **resolved** - `HKLM\...\Explorer\StartupApproved\
  {Run,Run32}` (read-only `reg query`, os-startup.md). Candor still never writes it (D.4: machine
  scope opens Settings > Apps > Startup instead).
- Which tasks are hidden: **resolved** - `TASK_ENUM_HIDDEN` returns 39 hidden of 223 to the
  non-elevated token.
- Own tasks without admin: **resolved** for a UAC-filtered admin account (register, enable,
  disable and delete under `\CandorTest\` work with no prompt). A true standard-user account
  (no Administrators membership) is a **stated limit** (VM).
- WINTRUST flags: **resolved as a written decision** - `WTD_UI_NONE`, `WTD_REVOKE_NONE`,
  `WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL`, `WTD_STATEACTION_VERIFY` then always
  `CLOSE`. Stated limit: no network monitor was run, so "no network traffic" is documented
  behaviour, not a measurement.
- EstimatedSize units: **partly resolved, rest a stated limit** - kilobytes by plausibility (Git
  344,562 -> 336 MiB). Whether a kilobyte is 1,024 or 1,000 bytes is not documented; Candor uses
  1,024 and labels the figure "reported by installer, unit unverified"
  (`ReportedUnit::KibibytesUnverified`).
- msiexec switches: **stated limit** - Candor starts `System32\msiexec.exe /x {ProductCode}`
  (Microsoft's documented uninstall switch); no uninstaller was run on this PC.
- Optimize-Volume admin need: **resolved by probe** - `Optimize-Volume -DriveLetter D -Analyze`
  as a standard user fails with "Access denied" (close.md), so re-trim and defragment need admin;
  the plan items carry `ElevationNeed::Always`. `chkdsk` needs admin (Microsoft documentation).
- Battery admin need: **resolved** - the battery query works as a standard user.
- BitLocker admin need: **resolved** - `manage-bde -status` fails with exit 0x80041003 and an
  "administrative rights" message; the report shows "unknown, report only" and never elevates.
  Stated limit: the parser reads the English layout only, so on this pt-BR system the status stays
  unknown even with admin (see "Needs your decision", 1).
- Restore-point admin need: **resolved** - `Get-ComputerRestorePoint` is refused ("access
  denied") to a standard user, so `Checkpoint-Computer` needs admin; without `--allow-admin`
  Windows refuses it, the refusal is reported and the Advanced items are skipped. Creating a
  restore point was not run here (it changes the system).
- Boot events and service start-type change: **resolved** - both refused to a standard user and
  mapped to `NeedsElevation` (`p3_admin_readers`); service listing and config reads work.
- NVMe adapter-property form: **resolved** - the KIOXIA drive refuses both forms.
- ATA SMART and `SMART_RCV_DRIVE_DATA`: **stated limit** - this PC has no ATA/SATA drive; access
  denied is mapped to `NeedsElevation` (unverified on a SATA machine).
- Disabling system tasks and quarantining leftovers under Program Files or ProgramData: **stated
  limit** - admin need per object is not probed; the helper is requested only after
  ERROR_ACCESS_DENIED and only with `--allow-admin`.
- Boot-time comparison thresholds (`MIN_BOOTS_PER_SIDE = 3`, `MIN_CHANGE_MS = 1000`,
  `MIN_CHANGE_PERCENT = 10`): design parameters, **stated limit** until boot history from a VM is
  compared.
- The service drift check: **stated limit** - the helper re-reads the start type and compares it
  with the recorded value right before `ChangeServiceConfig`; Windows offers no compare-and-set
  for service configuration, so a change made by another program between that read and the write
  (microseconds) is not detected. The read-back after the write is compared.
- Prefetch and BAM: still a later phase (access denied, probed in the plan).

### Deviations from the plan

None in behaviour. Choices inside the plan: machine-scope Run and Startup-folder entries are
report-only with a pointer to Settings (D.4); an offered restore point needs an explicit
`--restore-point` or `--no-restore-point`; `software leftovers` produces a Phase 2 cleanup plan
run with `candor clean run`; uninstall accepts only an `.exe` (checked on the given and on the
final path).

### Needs your decision

1. **BitLocker on localized Windows.** `manage-bde -status` output is parsed in its English layout;
   on this pt-BR PC the status stays "unknown" (it also needs admin). Keep (report only, unknown
   when localized), or read `Win32_EncryptableVolume` through WMI instead (a change of the plan's
   F approach)?
2. **Skipped Uninstall entries.** A bad Uninstall subkey is now skipped instead of failing the
   whole list, but the count of skipped entries and a cancel check inside the registry walk need a
   `candor-os` `InstalledSoftware` trait change. Approve that change?
3. **Restore point without admin.** Creating one needs admin, so with default options Windows
   refuses it and every Advanced item is skipped. Keep (the user adds `--allow-admin` for that
   operation), or offer the restore point only when `--allow-admin` is given?
4. **TRIM off on this PC.** NTFS `DisableDeleteNotify = 1`. Candor only reports it; turning TRIM
   on is yours to decide (`fsutil behavior set DisableDeleteNotify 0`, admin).
5. The open questions of Phases 1 and 2 still wait for you.

### What you should check by hand

- **Task Manager (Windows 10 and Windows 11), pending:** in a normal terminal run
  `candor startup`, pick one of your own user-scope Run entries, `candor startup plan --disable
  --id <id>`, then `candor startup run --plan <plan> --confirm <code> --item 0` (first with
  `--dry-run`; add `--no-restore-point` if the plan offers a restore point). Open Task Manager > Startup apps and check that the entry shows
  "Disabled"; then `candor startup undo` and run that plan, and check it shows "Enabled" again.
  Record the result here for both Windows versions.
- `candor disks`: read the drive, battery, BitLocker and TRIM lines; `candor disks plan` and its
  dry run (nothing is changed).
- `candor software` and `candor software leftovers` (the leftover plan never pre-selects).

### What runs only in the opt-in VM job

Nothing of Phase 3 is in the vm job yet; these stay unrun on this PC and are listed for it: a real
service start-type change and its undo through the elevated helper, disabling a `\Microsoft\` task,
a real uninstall through `msiexec /x` and through an UninstallString, creating a restore point,
Optimize-Volume `-ReTrim` and `chkdsk /scan`, boot-time history across several boots, own tasks
under a true standard-user account, ATA SMART on a SATA drive, and the Windows 10 Task Manager
check. The elevated CI job (hosted agents run as admin) runs `p3_admin_readers` read-only.

## Phase 4: File recovery (H): undo and recovery of files deleted by other means

Status: done on 2026-12-20 (Recycle Bin, deleted entries, deep scan, fast MFT scan A10). The
final `cargo xtask ci` passed every gate. Measured numbers and their commands are in this
section; anything not measured says "(unverified)".

### What was built

- candor-fs-parsers: `$I` v1/v2 (`recycle`), NTFS boot sector, FILE record (through `mft` 0.11.0)
  and runlist encode/decode, FAT32 boot sector and directory entries (LFN checksum, DOS times),
  exFAT boot sector and entry sets (SetChecksum, allocation bitmap), carving validators for JPEG,
  PNG, ZIP, PDF and MP4; the read-only `BlockSource` with `MemorySource`.
- candor-core `recovery`: per-file-system scanners (NTFS, exFAT, FAT32 with the high-word guess),
  deep scan of free space or the whole source, condition (Intact, PartiallyOverwritten,
  Unrecoverable with a reason) and structure verification, the limits panel, the Recycle Bin
  candidates, the confirmed recovery plan (hash + selection), restore (never overwrites, refuses
  the source volume and disk, re-checks before writing), JSON/Markdown report, audit entries,
  `HistoryKind::FileRecovery`, the measurement harness, and `PipeBlockSource` over the helper.
- candor-core `storage::mft`: the fast MFT scan (A10) from the helper's metadata frames, labelled
  "snapshot".
- candor-os-windows / candor-elevated: raw volume and image reads (GENERIC_READ only), volume
  identity, Recycle Bin listing, recovered-file writer (create-new only), shadow copy listing and
  copy-out behind the helper, VHDX attach (read-only), helper block serving and MFT serving.
- candor-cli: `candor recover limits | recycle-bin | scan | image | restore` (separate from
  `candor undo`) and `candor scan --fast --allow-admin`; every line through `cli.ftl` and the new
  `recovery.ftl`. No default command elevates; a volume source, `recover image` and `--fast`
  need `--allow-admin` and print the operation and the reason first.
- xtask: the raw-read write barrier gate in `cargo xtask ci` (fails on GENERIC_WRITE,
  FILE_GENERIC_WRITE or GENERIC_ALL in the raw-read modules; a test plants each name),
  `cargo xtask recovery-metrics [--out DIR]`, `cargo xtask images` (Windows-made VHDX images,
  admin, CI only), and the fuzz command picks up all 13 new targets from `fuzz/fuzz_targets`.
- CI: the test job writes and publishes `recovery-metrics.json`; the elevated job builds the
  Windows-made images, runs the admin-only recovery tests and publishes their metrics; the fuzz
  job runs every parser target.
- Dependencies: `mft` 0.11.0 (default features off), `crc32fast` 1.5.6, `fatfs` 0.3.6 (testkit
  only), `sha2` now also in candor-cli; rows in docs/DEPENDENCIES.md. `rust-version` is 1.90
  (mft needs it).
- After review: the recovery plan hash binds the source (image path, size and last-write time;
  volume GUID; Recycle Bin root) and restore refuses an edited source; each item's audit entry
  is written as soon as it finishes, and an audit failure stops the restore; content cut short
  fails the item; deep-scan hits at a listed entry's first offset are dropped (no double
  copies); copy-out holds the destination folder by handle, refuses junctions and reparse
  points and re-checks the final path; the shadow copy source must stay inside the snapshot and
  pass an AccessCheck for the caller (HiveNightmare); the helper has a 10-minute idle limit and
  cancellable reads; fatfs builds without chrono and the testkit uses a fixed clock.

### Test results (final `cargo xtask ci`, log D:\Rust\logs\p4-close-ci2.log)

- `Summary [ 485.514s] 1354 tests run: 1354 passed (1 slow), 12 skipped` (the skipped ones are
  child-process bodies run by their parent tests and the opt-in VM tests).
- By kind, counted from the 1354 PASS lines of that run:
  - unit (in-crate `#[cfg(test)]`): 891, among them the parser golden vectors and properties
    (`$I` v1/v2, runlist zero-length, negative-offset and sparse runs, encode-then-decode,
    exFAT SetChecksum, FAT LFN checksum, carving validators on valid, truncated-at-every-boundary
    and single-bit-flipped files, `arbitrary_bytes_never_panic`, `binary_parsers_never_panic`);
  - integration (`tests/`): 463, among them the Phase 4 binaries p4_recovery_fat 16,
    p4_recovery_flow 16, p4_recovery_carve 11, p4_mft_scan 10, p4_raw_read 10 (admin bodies
    `#[ignore]`d without `CANDOR_VM_TESTS=1`), p4_recovery_ntfs 8, p4_recovery_metrics 2, CLI
    recover_binary 5 and recover_restore 5 (wrong code, dry run, a real restore run twice with
    reports, audit and history, an edited source, an unknown plan);
  - doctests: 8 x "test result: ok".
- "format", "dependency direction: ok", "unsafe policy: ok", "raw-read write barrier: ok",
  "dependency table: ok", clippy -D warnings, rustdoc -D warnings and "advisories ok, bans ok,
  licenses ok, sources ok" all passed; the run ended with "ci: every gate passed" (exit 0).
- The run before it (log D:\Rust\logs\p4-close-ci.log) failed on `p4_recovery_fat
  fat32_times_are_decoded`: with fatfs's default features off (to drop the unmaintained chrono,
  RUSTSEC-2026-0543), fatfs wrote DOS date 0. The testkit now mounts its FAT32 images with a
  fixed clock (2024-05-17 10:30:20), which also keeps the images byte-identical between runs.
- `cargo tree -i chrono`: no such package in the graph. `grep -rn CONTRACT-STUB crates xtask`:
  nothing.

### Fuzz results (`cargo xtask fuzz --seconds 60`, Docker rust:1, log D:\Rust\logs\p4-verify-fuzz.log)

The gates verifier's run: exit 0 after 2,725 s, 23 targets (13 Phase 4 + 10 earlier), each
"Done N runs in 61 second(s)" (fat_boot_sector 62 s), no crash, `fuzz/artifacts/` holds 0
files. Phase 4 runs, in target order: carve_jpeg 10,264,831; carve_mp4 14,485,613; carve_pdf
1,282,524; carve_png 6,078,150; carve_zip 4,786,992; exfat_boot_sector 9,367,926;
exfat_entry_set 4,023,105; fat_boot_sector 6,334,972; fat_dir_entry 2,828,256;
ntfs_boot_sector 3,709,980; ntfs_file_record 2,861,620; ntfs_runlist 10,591,835; recycle_info
8,962,532. The close agent did not rerun fuzzing: no parser or fuzz file changed after that run.
Seed corpora (1 to 6 files per target) are in `fuzz/corpus/<target>` and the parser tests replay
them on Windows.

### Measured numbers

`cargo xtask recovery-metrics` (synthetic images, default scan options):

| image | deleted | found | byte-exact | names | full paths | condition correct | false positives | live hits |
|---|---|---|---|---|---|---|---|---|
| fat32-s1 / s2 | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 | 0 | 0 |
| fat32-s3 / s4 / s5 | 1 each | 1 each | 0 | 1 each | 1 each | 1 each | 0 | 0 |
| fat32-s6 | 1 | 1 | 1 | 0 | 0 | 1 | 0 | 0 |
| fat32-high-cluster | 2 | 2 | 2 | 2 | 2 | 2 | 0 | 0 |
| exfat-s1 / s2 | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 | 1 / 1 | 0 | 0 |
| exfat-s3 / s4 / s5 | 1 each | 1 each | 0 | 1 each | 1 each | 1 each | 0 | 0 |
| exfat-s6 | 1 | 1 | 1 | 0 | 0 | 1 | 0 | 0 |
| ntfs-synthetic-s1-s5 | 5 | 5 | 3 | 5 | 5 | 5 | 0 | 0 |

- Rerun by the close agent after the fixes (`cargo xtask recovery-metrics`, log
  D:\Rust\logs\p4-close-metrics.log, `target/recovery-metrics.json` 13,029 bytes): the same
  totals - deleted 19, found 19, byte-exact 11 (only the reported match counts), carved
  byte-exact 2 (counted apart: fat32-s6, exfat-s6), names 17, full paths 17, condition correct
  19, false positives 0, live-file hits 0.
- S1 and S2: 100% byte-exact (SHA-256) on FAT32, exFAT and NTFS. S5: 100% Unrecoverable.
- Confusion matrix (19 deleted files): every file on the diagonal (intact 9, structure-invalid 2,
  partially-overwritten 3, unrecoverable 3, carving-only 2); 0 false positives, 0 live-file hits.
- Block reads over the helper pipe (`cargo nextest run -p candor-elevated block_read_throughput
  --no-capture`, dev profile, 256 MiB sandbox image in the file cache): 64 KiB reads 307.5 and
  395.8 MiB/s, 1 MiB reads 318.8 and 410.7 MiB/s, 4 MiB reads 424.2 and 535.7 MiB/s (two runs).
- Windows-made images: (unverified) - elevated CI job only; no baseline committed yet.

### "(unverified)" items Phase 4 touched

- Results on Windows-made NTFS, exFAT and FAT32 images and the committed baseline.
- Whether Windows clears the FAT32 high word on deletion; exFAT SetChecksum mismatch rate.
- Raw volume and VHDX-attach reads, shadow copies, the real Recycle Bin restore, the fast MFT
  scan on a live volume, BitLocker plaintext through `\\.\X:`.
- `candor recover restore` end to end on real files (needs a second volume), `recover image`.
- Release-build throughput.
- VHDX served whole by the helper: the partition offset inside a VHDX and its CLI path are not
  built; the attach is read-only and runs only in the VM job.
- The UAC launch path of the helper session (`open_session` deadlines) has no unit test; VM job.
- Resolved this phase: S1/S2 byte-exact and S5 Unrecoverable on synthetic FAT32, exFAT and NTFS
  (measured above); block-read throughput over the helper pipe in the dev profile (measured
  above); cargo deny now clean (chrono gone with fatfs's default features off).

### Deviations from the plan

- None in approach. The CLI does not query part F's drive facts for the limits panel of a live
  volume: TRIM support, media and BitLocker show as unknown there, so the panel keeps its
  cautious entries (`candor disks` shows the facts).

### Needs your decision

- The `rust-version` 1.90 commit: Candor is not under git yet (the folder is untracked in the
  worktree), so it could not be committed on its own; commit it first when the project is added.
- Shadow copies (question 27): built behind the helper and tested with fakes only; the CLI has
  no `recover` verb for them yet and points to "Restore previous versions".
- The baseline for Windows-made images: take it from the first elevated CI run?
- FAT32 file whose cleared high word could not be resolved (no signature matched): the plan
  defines Intact by allocation only (PLAN.md line 1023), so such a file can still show
  "intact by allocation, content not verified" with a "first cluster unresolved" note and a
  limitation line, and the default selection (Intact and structure not invalid) pre-selects it.
  Keeping it out of the default selection would add a rule the plan does not have; say if you
  want it.

### What you should check by hand

- `candor recover scan --image <an image of a USB stick> --to <folder on another drive>`, then
  `candor recover restore --plan ID --confirm CODE --dry-run`, then without `--dry-run`.
- `candor recover recycle-bin` on your own account (lists only; nothing changes).

### What runs only in the opt-in VM or elevated job

`cargo xtask images` (create, format, attach VHDX), the `#[ignore]` tests of `p4_raw_read` and
`p4_mft_scan` (CANDOR_VM_TESTS=1), `recover scan --volume`, `recover image`, `scan --fast`, the
helper's UAC launch and session deadlines, the real shadow copy copy-out, and the Windows-made
image metrics (`metrics-elevated` artifact).

## Phase 5: GUI, reports, scheduling, privacy cleaning (G), packaging

**Status: built and verified; waiting for your approval.** Every gate of `cargo xtask ci` passes
locally (log D:\Rust\logs\p5-close-ci3.log). The plan's "done when" items still with you: a
signed installer and portable zip from the release job (signing route, question 3, and
cargo-cyclonedx on the release machine), the Narrator/NVDA pass, the standard-account Task
Scheduler test, and approving the phase (see "What you should check by hand").

Measured numbers come from the files under the session scratchpad `phase5-results/`
(gui-shell.md, gui-frontend.md, gui-actions.md, schedule-reports.md, privacy.md, packaging.md,
integrate.md, verify-gates.md, verify-review-gui.md, fix-core.md, fix-gui.md, fix-os.md,
close.md), each with the command that produced it. All were measured on 2026-12-20 on the
development machine (Windows 11 Pro 10.0.26300, Rust 1.100.1, Node 22.15.0, npm 10.9.2).

### What was built

- **candor-gui** (Tauri 2.13 + Vue 3.5/TypeScript): one window, created in `setup` with its
  WebView2 data in `<data folder>\webview` (`webview_data_dir`, also in portable mode); one
  capability granting exactly the 17 commands (each in `candor_gui::COMMANDS`, build.rs and
  `generate_handler!`); a strict CSP with no remote host, no plugins, no updater, no devUrl. A
  paged tree API (`TreePager`, 1 to 1,000 children a page); separate Undo and Recover pages;
  plan review with Review items never pre-selected and rule choices as unticked checkboxes; a
  real cleaning run is refused (`gui-error-dry-run-first`) unless the last dry run had the same
  selection; Recover writes only the plan of its own dry run (same hash, destination and files).
  Reports (plan, run, file-type trends, "Save HTML report"), Schedule and Privacy pages;
  keyboard navigation, screen-reader names, dark mode from the system theme. Every sentence
  comes from the Fluent files; blocking commands run off the main thread.
- **Reports**: self-contained HTML (`candor_core::report::html_report`: no script, no external
  URL, every value escaped, `lang` from the formatter; insta snapshot). File-type trends from
  history: a scan stores its record and every type's totals in one transaction (history schema
  5 adds the scan `scope`); a cancelled or truncated scan stores no samples.
- **Scheduling**: `config.toml` (schema 1, migrations, atomic save, read-only `read_config` for
  `show` and dry runs); `candor schedule show | apply | remove [--dry-run]` through
  `ITaskService` as the standard user, in `\Candor\`. Each task carries `--data-dir "<abs>"`.
  Own tasks are recognised by their Author; a task of another author in the folder is neither
  replaced nor deleted. The scan task runs `candor scan --report-only --profile NAME` (reports
  and history only, changes nothing); cleaning is off by default, Safe rules only and plan-only
  (`candor clean --scheduled --plan-only --rule ID...`).
- **G, privacy**: `candor privacy list | open | plan` and the GUI Privacy page; every item off,
  its loss stated first (also first in plan JSON, HTML, saved plan and dry run). The browser's own
  clear-data page is the default route; the native route plans whole cookie files only
  (`places.sqlite`, History, Web Data and formhistory never match), refused while the browser
  runs and re-checked right before execution. Secure overwrite is offered only on a hard disk
  and refuses compressed, sparse, encrypted, offline and multi-stream files; its limits (cluster
  slack, shadow copies, moved data, SSD remapping) are stated.
- **Packaging**: `cargo xtask release` builds the NSIS current-user installer, the portable zip
  with `portable.marker`, the license report (cargo-about), SBOM (cargo-cyclonedx), SHA-256
  list, and signs only through `CANDOR_SIGN_COMMAND` (docs/RELEASE.md); it names each missing
  tool. All three executables carry VERSIONINFO with the seven strings (candor and
  candor-elevated through embed-resource, candor-gui through tauri-winres); candor-elevated.exe
  has its `requireAdministrator` manifest. The CLI and GUI honour `portable.marker`.
- **Gates**: `cargo xtask ci` adds the frontend gate (npm ci, typecheck, tests, build,
  check:dist, `npm audit --audit-level=high`) and the offline-GUI check, which reads `cargo tree
  -e normal --target x86_64-pc-windows-msvc` for the shipped target. CI adds the `gui` job
  (ending with an unsigned `tauri build --bundles nsis`) and the `release` job. `deny.toml`
  admits `wry` and `webview2-com` only through wrappers naming their parent.
- **Close-step changes**: the cleaning decisions the CLI and GUI each had a copy of now live in
  candor-core (`ProtectedPaths::for_cleaning`, `PlanItem::needs_admin`, `held_until_purge`, 2
  new unit tests); the D5 paging test asserts the Phase 1 CPU budget on process CPU time
  (`GetProcessTimes`) and prints the wall time beside it; three GUI test-sandbox names were
  added to the i18n scanner's non-id list; RELEASE.md and the VM check list say where WebView2
  data goes.

### Test results (final `cargo xtask ci`, log D:\Rust\logs\p5-close-ci3.log)

- `Summary [ 511.415s] 1611 tests run: 1611 passed (1 slow), 12 skipped` (the skipped ones are
  child-process bodies run by their parent tests and the opt-in VM tests).
- By kind, counted from the 1611 PASS lines of that run: unit (in-crate `#[cfg(test)]`) 1,028
  (970 in libraries, 58 in binaries); integration (`tests/`) 583, among them the Phase 5
  binaries p5_paging, p5_schedule, p5_reports_html, p5_reports_trends, p5_privacy,
  p5_data_location, p5_privacy_os, p5_schedule_real_os (its 3 tests return early without
  `CANDOR_REAL_OS_TESTS=1`), the candor-gui commands and static_checks binaries, and the
  manifest/VERSIONINFO tests of all three executables; doc tests: 9 x "test result: ok" (no
  doc examples yet). Frontend: "Test Files 10 passed (10)", "Tests 70 passed (70)".
- "dependency direction: ok", "unsafe policy: ok", "raw-read write barrier: ok", "offline GUI:
  ok", "dependency table: ok", "rule-file schema: ok", format, clippy -D warnings, rustdoc -D
  warnings, "advisories ok, bans ok, licenses ok, sources ok", npm typecheck, build,
  "check-dist: 3 files, 0 external URLs", npm audit (5 moderate, 0 high) all passed; the run ended
  with "ci: every gate passed" (exit 0).
- The two runs before it failed and were fixed: p5-close-ci.log on
  `every_message_id_used_by_code_exists` (three GUI test-sandbox names looked like message ids);
  p5-close-ci2.log on the paging test's wall time, "slowest page 6.3398295s" with build_ms
  19,347, on a machine with 2.7 GB of free RAM; the budget is CPU time, which the test now
  measures.
- The gates verifier's earlier red gates (offline-GUI false positive from `cargo metadata`'s
  cross-platform feature union, 9 missing `rules-privacy-*-cookies-*` ids, the rule-set pick by
  position, the private rustdoc link) were fixed by the fixers and are green in this run.

### Fuzz results

- Close step, the one target whose parser changed after the verifier's run (`config.rs`):
  `cargo +nightly fuzz run config_toml` for 60 s in Docker rust:1 with the cache volumes of
  `cargo xtask fuzz` (it has no target filter; log D:\Rust\logs\p5-close-fuzz.log): exit 0,
  "Done 1090489 runs in 61 second(s)", no crash, `fuzz/artifacts/config_toml` empty.
- Gates verifier, every target (`cargo xtask fuzz --seconds 60`, Docker rust:1, log
  D:\Rust\logs\p5-verify-gates-fuzz.log): exit 0 in 1,590 s, 24 targets, 0 crashes;
  config_toml "Done 623662 runs in 61 second(s)"; lowest count rule_loader 52,440 runs.

### Measured numbers

- **Paging, 2,000,753 nodes** (`cargo nextest run -p candor-core --all-features --test
  p5_paging --no-capture`, alone, after the CPU change): build 4,132 ms; slowest page 1,096 ms
  wall / 1,093 ms CPU; all 18 pages 1,687 ms wall / 1,687 ms CPU; cached page 803 us; tree
  300,275,408 B; pager cache 10,006,240 B; peak working set 382,275,584 B; peak commit
  404,865,024 B. Budgets (Phase 1, 2,000,000 entries): 528 MiB working set, 560 MiB commit,
  5,000 ms CPU. The verifier's run: slowest 883 ms, all pages 1,351 ms, peak working set
  382,267,392 B.
- **Real CLI on a sandbox** (verifier, D:\CandorTestRoot\p5-verify-run): `report --html` 2,503
  bytes, 0 `<script`, 0 URL, the name `b&b's.tmp` only as `b&amp;b&#39;s.tmp`; `schedule
  apply --dry-run` registers only `scan --report-only` and `clean --scheduled --plan-only`;
  Review rules and a rule-less scheduled clean are refused; no task exists afterwards. The
  integrator's `scan --report-only` on 4 files: 0.116 s.
- **Release-profile build** (packaging builder, before the VERSIONINFO fixes): candor.exe
  9,692,160 B, candor-gui.exe 13,497,344 B, candor-elevated.exe 1,140,736 B. License report:
  275,563 B, 139 license sections, no link or resource.
- **Dependency trees** (close step, `cargo tree --locked -p candor-gui -e normal --target
  x86_64-pc-windows-msvc`): 294 unique crate versions, 274 distinct names (the earlier 294
  vs 274 disagreement was this difference); npm: 132 packages, 27 in the runtime tree.
- **Frontend**: bundle index.html 444 B, JS 152,508 B, CSS 3,967 B; the tree model adds 10,000
  pages of 200 in 540 ms and flattens 601 visible rows in 0.178 ms (all 2,000,001 rows: 992 ms,
  669 MiB heap, only if every page is loaded).

### "(unverified)" items Phase 5 touched

- The full `cargo xtask release`: cargo-cyclonedx is not installed here, so no installer, zip,
  SBOM or hash list was built; installer size (unverified).
- The GUI window was never started here: it would write its WebView2 data under
  `%LOCALAPPDATA%\Candor` on C:. Start-up, focus after scroll, the Blob download and live theme
  switching are covered by jsdom component tests only.
- Real Task Scheduler register/remove from a standard account and the foreign-author test
  (gated by `CANDOR_REAL_OS_TESTS=1`, not run here).
- Real browsers on their clear-data pages; Edge and Firefox help pages for those pages;
  `SHAddToRecentDocs`/jump-list clearing on real lists; secure overwrite on a real hard disk; the
  cloud-placeholder refusal on a real sync root.
- Building with the 1.92 MSRV toolchain; npm maintenance and license columns; `cargo geiger` for
  the Tauri crates; the release-profile VERSIONINFO of candor-gui.exe after the tauri-winres fix
  (the test reads the test-profile exe).

### Deviations from the plan

- None in approach. Gap fillings the plan leaves open: the scan profile file format (below) and
  the scheduled scan's ".md" report being the CLI text rendering.
- `deny.toml` checks only `x86_64-pc-windows-msvc` (Tauri pulls reqwest, hyper, mio and socket2
  only on other targets); every ban still applies to the shipped build. Listed below for your
  confirmation.

### Needs your decision

- **check:dist allow-list**: four literals stay in Vue's runtime bundle and are allow-listed in
  `frontend/scripts/check-dist.mjs`: the XML namespace names `http://www.w3.org/2000/svg`,
  `.../1998/Math/MathML`, `.../1999/xlink` (arguments of `createElementNS`, never fetched) and
  `https://vuejs.org/error-reference/` in a console error text. Accept, or strip the Vue string
  with a build-time replace (a patch of vendor output).
- **Scan profiles**: the plan names `--profile <name>` but defines no profile. Interim:
  `<data dir>\profiles\NAME.toml` with `schema_version = 1`, an absolute `target` and an optional
  `top`; the GUI has no editor for it yet.
- Question 29 (scheduled cleaning as a standing confirmation) stays open: the task only prepares
  a plan.
- Recent-list clearing (`clear_recent_item`) is in the core and OS layer but neither the CLI nor
  the GUI offers it yet.
- Signing route (question 3) and installing cargo-cyclonedx on the release machine.
- `deny.toml` limited to the Windows target (above).
- Tauri keeps its default features; a review suggested `default-features = false` with only
  what the window needs. That changes the measured tree, so it was left for your call.
- npm audit: 5 moderate advisories, all in the dev-only chain `@vue/test-utils -> js-beautify`
  (glob, minimatch, editorconfig); jsdom stays on 29 because 30/31 need Node 22.22.2.

### What you should check by hand

- The Narrator and NVDA screen-reader pass of the GUI (pending, manual).
- The standard-account Task Scheduler test (pending your run): `$env:CANDOR_REAL_OS_TESTS='1';
  cargo nextest run -p candor-os-windows --test p5_schedule_real_os` (registers and removes
  tasks under `\CandorTest\`, including the other-author case), then `candor schedule apply`
  and `candor schedule remove`, and check Task Scheduler shows nothing left.
- Start `candor-gui.exe` once: WebView2 data appears in `%LOCALAPPDATA%\Candor\webview` and not
  in `%LOCALAPPDATA%\local.candor.gui`; switch the Windows theme and see the GUI follow.
- `candor privacy list` on your profile (read-only), and `privacy open` for an installed browser.

### What runs only in the opt-in VM or release job

- `signtool verify /pa` on every signed output; silent install and uninstall of the NSIS
  installer; VERSIONINFO and manifest levels on the release outputs; the portable zip on a
  clean profile (`data` and `data\webview` beside the executables); the firewall check that the
  GUI makes no network request at start-up.
- Secure overwrite on a VHDX attached as an HDD; clearing recent lists and jump lists on a VM
  profile; real browsers on their clear-data pages; starting the `requireAdministrator` helper
  through UAC; the cloud-placeholder refusal on a real sync root.

## Reproducibility and release completeness (2026-12-20)

**Status: changed in the working tree; the full `cargo xtask ci` and a full release with the new
code are still to run.** The question audited: does the Candor folder alone let someone on a
fresh Windows PC reproduce the build and release every executable variant?

### Audit result

No, not before this round. The main findings:

- **Blockers.** The NSIS installer held only `candor-gui.exe`, while the GUI's schedules start
  `candor.exe` from its own folder and the CLI starts `candor-elevated.exe` from its own folder
  (V-G1). The signed variant could not be produced because no signing route was chosen (V-G3).
- **Major.** No `LICENSE` files for Candor's own `MIT OR Apache-2.0` (V-G6); the committed `D:`
  target folder with no documented override in README (V-G2); MSVC Build Tools and the Windows
  SDK (needed for `rc.exe`) missing from the prerequisites (T4); tool versions unpinned (T2,
  T3, T5); `.gitignore` hid `crates/candor-testkit/src/bin/` (O-G1); the CI pipeline never run
  and its setup undocumented (N1); no publish destination (V-G12).
- **Minor.** `Release.ps1` undocumented and blocked by the default execution policy (V-G17,
  N3); no single-variant build commands (V-G14); opt-in environment variables undocumented
  (O-G7); NSIS and WebView2 unrecorded (T13); MSRV and `llvm-tools-preview` unused (T10, T12);
  results cited from files outside the repository (O-G11); this file stale about the release
  (N2).

### What changed

- **Hygiene**: `LICENSE-MIT` and `LICENSE-APACHE` (copyright 2026 Matheus LLima); `.gitignore`
  un-ignores `**/src/bin/`; the structural check "ignored sources" (`checks::check_sources_not_ignored`,
  `git check-ignore --no-index` over every target's source); `recovery-metrics` and `budget`
  default to the real cargo target folder; `fuzz/corpus/README.md` and two `config_toml` seeds.
- **Toolchain**: `ci/tools.toml` (one list of pinned versions), `.nvmrc` 22.22.2, `engines` in the
  frontend `package.json`, the target in `rust-toolchain.toml`,
  `scripts/Install-Prerequisites.ps1`; CI on `windows-2025-vs2026`, tools from those files,
  release on `candor-v<version>` tags with the tag checked against `Cargo.toml`, signing
  variables passed through when defined.
- **Release code** (`xtask/src/release.rs`): CLI and helper built and signed before the GUI
  bundle and passed to `tauri build --config` as `bundle.externalBin` (not in `tauri.conf.json`,
  because tauri-build would then need the staged files on every build of candor-gui); a check of
  the generated `installer.nsi`; `licenses\` with Candor's two license files, one cargo-about
  report per shipped executable and the frontend's npm licenses; SBOMs for the shipped packages
  and the frontend; `--remap-path-prefix`; zip file times from `SOURCE_DATE_EPOCH` or HEAD; the
  `cargo xtask` alias with `--locked`.
- **Release scripts**: `scripts/Release.ps1` (version bump in five files restored on failure,
  gates with `CI=true`, `CANDOR_TEST_ROOT` checks, `-SignTool`, `x.y.z` only) and
  `scripts/Test-Release.ps1` (read-only release checks; `-OnThrowawayVm` install and uninstall).
- **Docs**: `docs/RELEASE.md` (the single tools table, fresh-PC steps, setup script, build
  output folder, one-command release, single variants, both signing routes, NSIS, WebView2,
  "Needs your decision"), `docs/getting-started.md` (with the administrator VHDX recipe for a
  test drive on a PC with only `C:`, T6), `crates/candor-gui/docs/getting-started.md`,
  `CONTRIBUTING.md` (environment variables, snapshots, fuzz seeds, pipeline setup), `README.md`,
  `CHANGELOG.md`.

### Your four decisions (2026-12-20), as applied

1. The NSIS installer installs `candor-gui.exe`, `candor.exe` and `candor-elevated.exe`
   (Tauri `bundle.externalBin`, built and signed before the GUI bundle).
2. `.cargo/config.toml` keeps `target-dir = "D:/Rust/target/candor"` for this PC; the docs and
   the setup script give the override (`CARGO_TARGET_DIR`, or the one line).
3. Releases stay unsigned by default; `docs/RELEASE.md` documents the OV-certificate route (by
   thumbprint) and Microsoft Artifact Signing; CI passes `CANDOR_SIGN_COMMAND` and
   `CANDOR_SIGNTOOL` when they are defined.
4. `LICENSE-MIT` and `LICENSE-APACHE` match `license = "MIT OR Apache-2.0"` and ship in the
   installer and the zip.

### Verification reported by the builders

- `cargo nextest run -p xtask`: "88 tests run: 88 passed"; the release tests alone: "42 tests
  run: 42 passed, 47 skipped"; `cargo fmt` and clippy `-D warnings` on xtask clean.
- An installer built by hand with the new release code: its `installer.nsi` lists
  `candor-gui.exe`, `candor.exe`, `candor-elevated.exe` and `licenses\`.
- `Install-Prerequisites.ps1` on the development PC: "15 OK, 2 required item(s) not OK, 17
  checked" (Node.js 22.15.0 instead of 22.22.2; `CANDOR_TEST_ROOT` not set for the user).
- `Test-Release.ps1` against the 0.1.0 folder below: "50 passed, 3 failed, 1 warnings, 2
  skipped"; that folder predates the release changes.

### 0.1.0 development release (unsigned, superseded)

- Where: `D:\release\candor-0.1.0` on the development PC, not in the repository. Written
  2026-12-20 18:36 to 18:42 (UTC-3).
- Built from the working tree before commit `6903b8f7` (which added `Release.ps1` at 19:06);
  the exact source state and the command line were not recorded, and no build log was kept.
- Unsigned, and built with the release code from before this round: the installer holds only
  `candor-gui.exe` (V-G1), the folder has one `THIRD-PARTY-LICENSES.html`, SBOMs for all ten
  workspace packages and no `LICENSE` files. Do not publish it; the next release replaces it.
- Tools on that PC (checked afterwards): rustc 1.100.1, Node.js 22.15.0, npm 10.9.2,
  cargo-about 0.9.3, cargo-cyclonedx 0.5.10, Visual Studio Community 2026 MSVC tools, Windows
  SDK 10.0.28000.0 (the newest installed, which the linker uses), `@tauri-apps/cli` 2.13.1, NSIS
  3.13.
- Sizes: `Candor_0.1.0_x64-setup.exe` 3,859,992 bytes; `Candor-0.1.0-portable.zip` 9,685,887
  bytes.
- `SHA256SUMS.txt`:

  ```text
  1350468330d7e31253de89645ff53271eb9b87c44e7f1ce4dd6d127cecda6d8c  Candor-0.1.0-portable.zip
  3305eddb46b3ee8fd973d738b7015e6b6cf2de9c78e414b8d2520149b6fa3cac  Candor_0.1.0_x64-setup.exe
  5942300d79028a355a044a9a59ecd6e927f38726cf1c0f46a0db2611348f4743  THIRD-PARTY-LICENSES.html
  5443dd7644908eeaf311009e6070392700c564e7b0ccfe605e63c5efd25ad471  sbom/candor-cli.cdx.json
  73225c59f548bf3e5ca6cbe397361170a4fb0a78b8ed143f19e59329ef15f459  sbom/candor-core.cdx.json
  9e9481c57ea3e6ec6c5fd1884260d9eb6071846c5ed4ac7f6c3812b80306781d  sbom/candor-elevated.cdx.json
  e77b76b878c5bf7f0566440fb28920f3e57b783a7d2521c8722ba49486359d6e  sbom/candor-fs-parsers.cdx.json
  f8c0eb31888c369c7b7d6d51fefa01b16eb29fe1873d2595a2b8ac65d46d8c30  sbom/candor-gui.cdx.json
  188c9a4b70d1b87fd68d6ed30fc0cc594b12c52d5ddcd1f16fae8fdf95ea762d  sbom/candor-os-windows.cdx.json
  be6f0f99aa9009be14a82af3991df6d60fde269af1ce5dd09e58e7dfa27fc4e5  sbom/candor-os.cdx.json
  1b8e851b2f10ebeafc695e31e945218dd1a8c8cc505a8abe6908822dbed7c06c  sbom/candor-rules.cdx.json
  8b2ff140f59db76e413c86a0dc0360d64d39652ecd3aae9c01c03ac3c44d6dea  sbom/candor-testkit.cdx.json
  f479a336360bb3bb95ab2dbca88d5112ab8cbd6ab4d8fdc1ee90f313fd3f493c  sbom/xtask.cdx.json
  ```

- The Phase 5 lines above that say no installer, zip, SBOM or hash list was built are superseded
  by this entry; earlier sections stay as written.

### Results kept outside the repository

The phase sections above cite build logs on the development PC and session scratchpad folders
(`phaseN-results/`). Those files are not in the repository and are not kept; the numbers written
in each section are the record.

### Needs your decision

- Publish destination, and the location the About page shows (V-G12).
- Signing route for the first signed release, and the `publisher` name in `tauri.conf.json`
  (V-G3).
- ARM64 build, offline-WebView2 installer, Store package (V-G18).
- Offline release path with pre-seeded NSIS (T13).
- MSRV job for `rust-version = "1.92"`, or raise it to 1.100 (T10).
- Drop `llvm-tools-preview`, or add the coverage and geiger job (T12).
- Which disposable VM pool runs `Test-Release.ps1 -OnThrowawayVm` and the firewall check
  (V-G11).

### Left after this round

- A toolchain record (`rustc -vV`, linker, `rc.exe`, Node.js, npm and cargo tool versions)
  written into each release folder (T4).
- `engine-strict=true` in `crates/candor-gui/frontend/.npmrc` once this PC has Node.js 22.22.2,
  and the root `engines` in `package-lock.json` (T5).
- `tauri.conf.json`: `copyright` still names "the Candor contributors", and `bundle.licenseFile`
  is not set (V-G6).
- The release job's 90-minute timeout is a guess until a measured run (V-G16).
- The first Azure Pipelines run: record its run id here (N1).

### Finish round (2026-12-20)

Items the fix round left because each sat in a file another fixer owned, now done in the
working tree (not committed):

- Scripts: `Release.ps1` checks the tool versions (`Install-Prerequisites.ps1 -Only
  rust-toolchain,rust-host,node,npm,cargo-nextest,cargo-deny,cargo-about,cargo-cyclonedx`, check
  mode) before it changes anything and stops on a mismatch; `-AllowToolMismatch` makes that a
  warning, sets `npm_config_engine_strict=false` for the run and repeats it in the closing
  summary (T2). `Assert-TestRoot` also requires the `CANDOR_TEST_ROOT` drive and folder to exist
  and points to `Mount-DiskImage` and "A test drive on a PC with only `C:`". `Test-Release.ps1`
  expects `toolchain.txt` in the folder and in `SHA256SUMS.txt`. `Install-Prerequisites.ps1`
  installs rustup with `--scope user` and `--override '-y --default-toolchain none
  --default-host x86_64-pc-windows-msvc'`, and reports a rustup older than 1.28.0 as `WRONG
  VERSION` (fix `rustup self update`; R10, R11).
- CI: the `release` job runs `Test-Release.ps1 -ReleaseDir` (read-only, `-RequireSigned` when
  signed) on `$(Build.ArtifactStagingDirectory)\candor-release` before publishing it (V-G11);
  the `vm` job and its VM pool stay under "Needs your decision".
- Node.js pin (T5): the ignored `crates/candor-gui/frontend/.npmrc` with `engine-strict=true` was
  deleted. The repository-root `.gitignore` ignores `.npmrc` as a credentials guard and the
  secrets guard blocks the name, so it could never be committed, and it broke `npm ci` on this
  PC's Node.js 22.15.0. The pin is enforced by `Release.ps1`, `package.json` `engines`, `.nvmrc`
  and the CI `NodeTool` step instead. This replaces the `.npmrc` item under "Left after this
  round".
- Code (the other finisher): `LegalCopyright` in `candor.exe` and `candor-elevated.exe`, exact
  `cargo install --locked --version` hints for missing cargo tools, `nextest-version` in
  `.config/nextest.toml`, a CI build fails when the "ignored sources" check cannot run, the
  pinned-nightly cargo-fuzz install in `cargo xtask fuzz`, and no unzipped portable folder in
  the release output folder. The `toolchain.txt` record (T4) is written by `cargo xtask release`.
- Docs: `docs/RELEASE.md` documents all of the above and says that byte-identical output across
  PCs is not verified, listing the files expected to differ (SBOM timestamps and serial numbers,
  `toolchain.txt`, signatures when signed, and so `SHA256SUMS.txt`); the CI release job restores
  no build-output cache (V-G8).
- Kept on purpose: the `/*.cdx.json` line in `crates/candor-gui/.gitignore`, although `Candor/.gitignore`
  already ignores `*.cdx.json`, because the xtask test `plain_gui_builds_need_no_staged_files` asserts
  it; `bundle.licenseFile` in `tauri.conf.json` stays unset, because a dual license
  (`MIT OR Apache-2.0`) has no single click-through text (both files ship in `licenses\`).
- `Test-Release.ps1 -ReleaseDir` (read-only) on the reproduction run's 0.1.0 output folder,
  outside the repository, which predates both finishers: "Summary: 61 passed, 1 failed, 1 warnings, 2 skipped". The failure,
  `candor.exe` without `LegalCopyright`, is what the code finisher fixes. The warning,
  `candor-gui.exe` without an explicit `requestedExecutionLevel`, is not addressed by this
  round. The two skips are the installer file list (no 7-Zip on this PC) and the install test
  (read-only mode).
- Left for you: after Node.js 22.22.2 is installed on this PC, run `npm install
  --package-lock-only` in `crates/candor-gui/frontend` so the root `engines` of
  `package-lock.json` (still `>=22.13.0`) follows `package.json`, and commit the lock.
