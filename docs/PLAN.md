# Candor: plan

**Status:** Stage 1 plan, 2026-12-19, awaiting your approval. No code has been written. "Candor" is a provisional name.

## Summary

Candor is feasible on Windows 10 and 11 as a read-only-by-default Rust tool, but most capabilities are **Partial**, not fully reliable, and the plan says so in each section. What works well without administrator rights: storage analysis by directory walk (sizes, largest items, empty folders, hard links counted once, unreadable paths reported, cloud files never downloaded), per-process memory and CPU, the cleaning engine with dry run, quarantine and undo, startup and installed-software inventories, drive type and NVMe health where the driver answers, reports, history and logs. What is limited by Windows itself: "last access" and "last use" dates are often not maintained, so "old" and "unused" are approximate; process memory never adds up to "in use" (the gap is shown, not hidden); true per-process disk and network bytes need an elevated kernel trace; the format Task Manager uses to disable startup entries is undocumented; ATA S.M.A.R.T. and boot-time data need admin; privacy cleaning depends on browser file formats that change; overwriting cannot be guaranteed on SSDs. Recovery of files deleted by other means works only for what the disk still holds: it is **Not reliably possible** on SSDs after TRIM and on ReFS, and carved files have no names. Every elevated step runs in a separate one-shot helper, only when you ask, with the reason shown first. The largest open items are your answers in "Questions for you", code signing eligibility, security-software reactions to raw disk reads, and the memory budget on very large drives, which Phase 1 measures before anything else builds on it.

## How to read this plan

- **Risk levels** for every recommendation (safety rule 4): **Safe** (regenerated data such as temp files and caches), **Review** (your own files; never pre-selected), **Advanced** (operating system components, changed only through Windows' own mechanisms).
- **Verdict words** for each capability: **Reliable** (works as specified on Windows 10 and 11), **Partial** (works with the limits stated next to it), **Not reliably possible** (cannot be done dependably, with the reason).
- **Citations** are inline Markdown links to the page that was actually opened. Some sections use reference-style links, defined at the end of that section under "Sources".
- **(unverified)** marks a statement that could not be confirmed from a source or a probe on this machine. The text says what would verify it, usually a test in a named phase.
- **For a C# developer:** notes explain where Rust differs from what you would expect in C# (ownership instead of garbage collection, `Result` instead of exceptions, traits instead of interfaces and dependency injection, `Drop` instead of `IDisposable`, cargo features).
- Crate names used throughout: candor-core, candor-os, candor-os-windows, candor-fs-parsers, candor-rules, candor-cli, candor-gui, candor-elevated, candor-testkit, plus xtask and fuzz/.

## Feasibility at a glance

Details, limits and sources are in each capability's section. Where two sections differed, this table uses the more cautious verdict.

| Area | Capability | Verdict | Main limits | Admin needed? | Phase |
|---|---|---|---|---|---|
| A | Storage analysis | Partial | Sizes, largest items, empty folders, unreadable-path reporting and cloud safety are Reliable. "Old" uses last-write time because last-access updates are often off; duplicates skip cloud-only, offline and locked files; broken-shortcut checks are Unknown for removable, network or unmounted targets; allocated size of WOF-compressed files is unverified until a Phase 1 test; the fast MFT scan is NTFS only. | No for the directory walk. Yes for the optional fast MFT scan (volume handle). | 1 |
| B | Cleaning recommendations | Partial | Finding and sizing is Reliable. Files in use are skipped; Windows components go only through Disk Cleanup handlers, DISM and other OS commands; some items are report-only (for example the page file and Windows\Installer). | No for user temp, browser and developer caches, Downloads and the Recycle Bin. Yes for DISM, system Disk Cleanup handlers, Delivery Optimization cache and shadow-copy commands. | 2 |
| C | RAM and live resources | Partial | Memory and CPU per process and the trend flag are Reliable. The process sum never equals "in use" (gap shown as named lines and a "not attributed" remainder); grouping into applications is partly inferred; per-process disk I/O counts all I/O, not only disk; network gives connections but no bytes; GPU needs a WDDM 2.0+ driver and undocumented counter names. | No. Yes only for an optional later ETW trace for network bytes and true disk I/O. | 1 |
| D | Startup and background load | Partial | Listing entries, tasks, services and publishers is Reliable. Task Manager's disable format is undocumented; boot-impact data needs admin; browser extensions are read-only. | No to list. Yes for boot-time history, service start-type changes and system-wide entries. | 3 |
| E | Installed software | Partial | List, install date and own uninstaller are Reliable. Size is self-reported (a measured size is shown beside it); last use is weak evidence; leftovers are a heuristic and get Review risk only. | No. Uninstallers raise their own prompt. | 3 |
| F | Disk health and maintenance | Partial | Drive type, TRIM state and NVMe health work where the driver answers; one NVMe drive here refused. ATA S.M.A.R.T. and reliability counters need admin; USB devices may answer nothing. Maintenance only through Optimize-Volume and chkdsk. | No for drive type and NVMe health. Yes for ATA S.M.A.R.T., reliability counters and chkdsk. | 3 |
| G | Privacy cleaning (off by default) | Partial | Removing a whole store with the browser closed is Reliable. Selective edits depend on browser database schemas that change; Firefox keeps history and bookmarks in one file. Overwriting is not reliable on SSDs. | No. | 5 |
| H.1 | Undo of Candor's own removals | Partial | Content, times, attributes, streams and DACL are restored exactly. A foreign owner or the SACL needs privileges; hard links are handled only partly. | No, except restoring a foreign owner or SACL. | 2 |
| H.2 | Recovery of files deleted by other means | Partial | Recycle Bin is Reliable. Shadow copies need a copy from before the deletion. NTFS, exFAT and FAT32 entries need unreused clusters (FAT32: contiguous files only). Carving gives no names and loses fragmented files. **Not reliably possible:** SSDs after TRIM, ReFS. | No for your own Recycle Bin and disk-image files. Yes for shadow copies, raw volume reads and attaching VHD images. | 4 |
| I | Reports, history and automation | Partial | Reports, history and the exclusion list are Reliable. Scheduled tasks registered by a standard user without a stored password run only while you are signed in; registration from a standard account is unverified until Phase 5. | No. | 2 (scheduling 5) |
| J | Logging and limits | Reliable | All in Candor's own process and files. The audit log is tamper-evident, not tamper-proof. | No. | 2 |

## Contents

- Summary
- How to read this plan
- Feasibility at a glance
- Contents
- A. Storage analysis
- B. Cleaning recommendations
- G. Privacy cleaning
- Cleaning rule format
- Quarantine, Recycle Bin and undo
- C. RAM and live resources
- D. Startup and background load
- E. Installed software
- F. Disk health and maintenance
- Crates for D, E and F
- Admin needs (D, E, F)
- Tests (D, E, F)
- H. File recovery
- Architecture
- Graphical interface options
- Build environment
- Quality gates and dependency policy
- Continuous integration
- Distribution, signing and security software
- Build phases
- Features you did not list
- Risks
- Questions for you
- Sources

## A. Storage analysis

All of area A is read-only (rules 1, 7, 8). Logic: `candor-core`; OS calls: `candor-os-windows` behind `candor-os` traits; on-disk parsing: `candor-fs-parsers`.

### A.1 Feasibility on Windows

| # | Capability | Verdict | Limits / reason |
|---|---|---|---|
| A1 | Space per drive, folder, file type, largest first | Reliable | Covers readable paths (A9). |
| A2 | Largest files and folders | Reliable | Top-K during the scan; folders from subtree totals. |
| A3 | Old and unused files | Partial | Last access is often not maintained (A.3.2); age uses last-write time unless updates are on, and says which. |
| A4 | Duplicates (size, partial hash, full hash) | Partial | Cloud-only, offline, locked files are "not compared"; hashing is opt-in. |
| A5 | Empty folders | Reliable | Three states: Empty, NotEmpty, Unknown. Only Empty is listed. |
| A6 | Broken shortcuts | Partial | Targets on removable, network or unmounted volumes, or shell-item-only links, are Unknown. |
| A7 | Correct counting | Partial | Reliable on NTFS except allocated size of WOF (CompactOS) files: unverified until a Phase 1 test. |
| A8 | Cloud placeholders never hydrated | Reliable | Placeholder data is never opened; cloud-only folders are not expanded by default (size Unknown). |
| A9 | Unreadable paths reported | Reliable | Every failure is a typed record. |
| A10 | Fast scan through the MFT | Partial | NTFS only, admin, snapshot of a live volume; the walk stays fallback and reference. |
| A11 | Low priority, cancel, progress, millions of files | Reliable | Fixed node size; memory formula A.4.4, measured in Phase 1. |

### A.2 Existing tools

| Tool | What it does (own page) | License |
|---|---|---|
| [WinDirStat](https://windirstat.net/) | Treemaps, file types, logical vs physical size, hash duplicates, "Elevate for accelerated local NTFS scans". | GPL v3+ ([README](https://github.com/windirstat/windirstat)) |
| [WizTree](https://diskanalyzer.com/about) | Reads the MFT directly on NTFS; counts hard links once ([home](https://diskanalyzer.com/)). | Free for personal use; paid licenses |
| [TreeSize](https://www.jam-software.com/treesize_free) | Free and paid editions; scan method not verified. | Proprietary |
| [SpaceSniffer](http://www.uderzo.it/main_products/space_sniffer/) | Portable treemap of folders and files. | Freeware |
| [Everything](https://www.voidtools.com/faq/) | Name index; needs its service or admin for NTFS; updated from the USN journal. | Freeware |
| [dust](https://github.com/bootandy/dust) | `du`-like tree; hard links counted once; `-s` apparent size. | Apache-2.0 |
| [dua-cli](https://github.com/Byron/dua-cli) | Parallel usage; interactive delete; `dua clean` lists candidates. | MIT |
| [Czkawka/Krokiet](https://github.com/qarmin/czkawka) | Duplicates, empty folders, big files, invalid symlinks, broken files; Krokiet replaces Czkawka GTK (last: 12.0). | `czkawka_core` MIT |

### A.3 OS interfaces and rules

#### A.3.1 Enumeration (default scan, no admin)

| Interface | Gives | Use |
|---|---|---|
| `GetFileInformationByHandleEx` + [FILE_ID_BOTH_DIR_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_both_dir_info) | Times, `EndOfFile`, `AllocationSize`, attributes, 64-bit `FileId`, name; Vista+. | Main walker; no per-file open. |
| [FILE_ID_EXTD_DIR_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_extd_dir_info) | Adds `ReparsePointTag`, 128-bit ID; page lists client support as "None supported". | Only if a Phase 1 probe works (unverified). |
| [FindFirstFileExW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findfirstfileexw) (`FindExInfoBasic`, `FIND_FIRST_EX_LARGE_FETCH`) | [WIN32_FIND_DATAW](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-win32_find_dataw): attributes, times, size, reparse tag in `dwReserved0`; no allocation size, no file ID. | Fallback walker; reparse-tag source. |
| [GetCompressedFileSizeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getcompressedfilesizew) | "Actual number of bytes of disk storage" (compressed or sparse size). | Only for compressed, sparse or WOF entries; never for cloud entries. |
| [GetDiskFreeSpaceW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdiskfreespacew) | Cluster geometry, free and total clusters. | Drive totals; progress. |

Rust's `DirEntry::metadata` needs "no extra system calls" on Windows ([std](https://doc.rust-lang.org/std/fs/struct.DirEntry.html)) but comes from find data (no allocation size, no file ID), so std-based walkers need an extra open per file for A7. Candor owns its walker.

#### A.3.2 What "last access" means (A3)

- NTFS delays last-access updates "by up to 1 hour" ([WIN32_FIND_DATAW](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-win32_find_dataw)).
- Since Windows 10 v1803 `NtfsDisableLastAccessUpdate` is a bit field; `0x2` = system managed. On clients, updates are on if `NtfsLastAccessUpdatePolicyVolumeSizeThreshold` is 0, or the boot volume is at most that many GB, or (before v2004, threshold undefined) at most 128 GB; else off. At startup NTFS sets bit `0x1` to the effective state ([MS-FSA note 17](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/4e3695bd-7574-4f24-a223-b4679c065b63)).
- Design: read the value (standard-user access unverified); bit `0x1` set or unreadable means age = last-write time.
- Listing folders can update their last access ([fsutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior)), as can reading. For rule 1 each handle Candor opens first calls [SetFileTime](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfiletime) with `0xFFFFFFFF`, which prevents "file operations using the given handle from modifying the last access time". Needs `FILE_WRITE_ATTRIBUTES`; if denied, record `LastAccessNotSuppressed` (strict mode skips).

#### A.3.3 Hard links, reparse points, long paths

- Identity: file ID plus volume serial "uniquely identify a file on a single computer"; NTFS keeps the ID until deletion; FAT IDs can change; on ReFS the 64-bit ID "is not guaranteed to be unique" and the 128-bit `FileIdInfo` is needed ([BY_HANDLE_FILE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information), [FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)).
- Hard links once: after the walk, sort file nodes by (serial, `FileId`); equal keys are one file, charged to the first path; others show "hard link, counted at …".
- Reparse points: a tag's name-surrogate bit means it "represents another named entity" ([tags](https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-point-tags)). Never descend into a name-surrogate folder (junction, mount point, symlink); record it as a link node. Other tags (cloud, WOF) are normal entries. Link handles use `FILE_FLAG_OPEN_REPARSE_POINT` ([CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)).
- Long paths: internal paths use `\\?\`, which lifts `MAX_PATH` ([naming](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)); no reliance on `LongPathsEnabled` ([limits](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation)).

#### A.3.4 Compressed, sparse, WOF

- `FILE_ATTRIBUTE_COMPRESSED` (0x800), `FILE_ATTRIBUTE_SPARSE_FILE` (0x200) ([attributes](https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants)); sparse files get no disk space "except in regions where it contains nonzero data" ([sparse](https://learn.microsoft.com/en-us/windows/win32/fileio/sparse-files)).
- WOF: `compact /EXE` and `/CompactOs` ([compact](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/compact), [Compact OS](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/compact-os)); tag `IO_REPARSE_TAG_WOF` exists ([tags](https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-point-tags)), its use by these files unverified. Which size API matches Explorer's "Size on disk" is unverified; a Phase 1 test decides.
- Nodes keep both sizes; totals say which (default allocated: it is what frees space).

#### A.3.5 Cloud placeholders (rule 7)

- `RECALL_ON_OPEN` (0x40000): opening "will cause at least some of it to be fetched from a remote store". `RECALL_ON_DATA_ACCESS` (0x400000): reading the file, or enumerating such a folder, fetches content. Also `OFFLINE`, `PINNED`, `UNPINNED` ([attributes](https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants)). Placeholders "automatically hydrate into full files under normal use" ([Cloud Files](https://learn.microsoft.com/en-us/windows/win32/cfapi/build-a-cloud-file-sync-engine)). [CfGetPlaceholderStateFromFindData](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfgetplaceholderstatefromfinddata) classifies from find data alone (in [windows-sys](https://docs.rs/windows-sys/latest/windows_sys/Win32/Storage/CloudFilters/fn.CfGetPlaceholderStateFromFindData.html)).
- Rules: (1) never open a file with a recall or offline attribute; (2) by default do not enumerate a folder with a recall attribute; report "cloud folder, not expanded"; (3) hashing, shortcut checks and `GetCompressedFileSizeW` skip cloud entries; (4) the content-reading trait accepts only a non-cloud node type, so the compiler enforces (1).

#### A.3.6 Priority, cancellation, progress

- Scanner threads use `THREAD_MODE_BACKGROUND_BEGIN` ([SetThreadPriority](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadpriority)). The CLI may use `PROCESS_MODE_BACKGROUND_BEGIN`; the GUI must not: "processes that interact with the user should not use" it ([SetPriorityClass](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass)). Hash reads set a low [I/O priority hint](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_io_priority_hint_info) (drivers may ignore it).
- Cancel token checked per folder batch and hash block; result marked `Incomplete`. Progress: atomic counters; percent = allocated bytes seen / volume used bytes (approximate).

### A.4 Design

#### A.4.1 Flow

`Scanner` takes a `VolumeSource` trait, returns `ScanTree` and `ScanIssues`; analyses A1–A6 are pure functions over the tree. Hashing and shortcuts use `ContentReader` (non-cloud only) and `PathProbe` (attributes only).

For a C# developer: no DI container; the core is generic over traits (like interfaces), tests pass fakes, the CLI passes the Windows implementation.

#### A.4.2 Unreadable paths (A9)

`ScanIssue` (path, operation, kind, OS code); kinds: AccessDenied, SharingViolation, NotFound, PathTooLong, CloudNotExpanded, ReparseNotFollowed, LastAccessNotSuppressed, Other. Reports list them; a folder with issues shows "at least N bytes".

For a C# developer: issues are values, not exceptions; functions return `Result<T, E>` and the compiler makes callers handle every error case.

#### A.4.3 Analyses

- A1–A3: post-order subtree totals; per-extension totals; top-K min-heap; age classifier with injected clock and `LastAccessPolicy`.
- A4: group by logical size (zero-length files go to "empty files"; user minimum size); drop hard links (same file key); hash first and last block (size set in Phase 1); full hash of survivors. SHA-256 (`sha2`) for both, the same hash the quarantine manifest (rule 6), audit log and image sidecars use: one hash everywhere. Review, never pre-selected.
- A5: Empty = listed and holds nothing or only Empty folders; any issue gives Unknown.
- A6: parse `.lnk` with the pure `lnk` crate ([MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943)); probe the target; Broken = on a mounted fixed local volume and missing. `IShellLink::Resolve` is rejected: it may search, use link tracking, show a dialog, and with `SLR_UPDATE` rewrite the link ([Resolve](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-ishelllinkw-resolve)), which breaks rule 1.

#### A.4.4 Data model and memory formula

`ScanTree` is an arena, defined once in "Architecture > Data model": `Vec<Node>` indexed by `u32`, names in an interner (`NameId`), and a `FileKey` (volume serial + 128-bit file ID) kept in a side table only for nodes with link count > 1 and for plan items. No per-node file ID and no per-node name bytes.

`M_tree = N × size_of::<Node>() + U × (L + per-name overhead) + N_issues × S_issue + side tables`; N = entries, U = distinct names, L = average name bytes, S_issue = measured issue size; side tables = FileKeys for hard-linked nodes. `size_of::<Node>()` is asserted by a Phase 1 unit test and the total is measured by the budget harness; no total is estimated here. If Phase 1 exceeds the memory limit, files under a "detail threshold" fold into a per-folder bucket (count and sizes kept, names dropped).

For a C# developer: no per-node objects and no GC; indices replace references, avoiding borrow problems in a parent/child graph.

#### A.4.5 Fast scan through the MFT (A10)

- Open `\\.\C:` (`OPEN_EXISTING`; "The caller must have administrative privileges", [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)); volume data from [FSCTL_GET_NTFS_VOLUME_DATA](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_ntfs_volume_data); read `$MFT` through its data runs; parse with the `mft` crate, which gives "a record for every file and folder, with its full path, sizes, flags" ([README](https://github.com/omerbenamram/mft)) from any `Read + Seek` ([MftParser](https://docs.rs/mft/latest/mft/mft/struct.MftParser.html)). If it cannot map `$MFT`'s own runs on a live volume (unverified), `candor-fs-parsers` does (fuzzed).
- [FSCTL_ENUM_USN_DATA](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_enum_usn_data) is rejected as size source: [USN_RECORD_V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) has names, parents and attributes, no sizes. USN journal: later option for incremental rescans.
- Raw reads run in `candor-elevated`, started only when the user picks fast scan, reason shown (rule 8). MFT records can hold small files' data inline, so the helper parses and sends only metadata.
- A live volume's on-disk MFT can lag the cache (the [ntfs README](https://github.com/ColinFinck/ntfs) mentions the lazy writer). Results are labelled "snapshot"; actions re-check paths via the normal API.

#### A.4.6 Crates

| Crate | Version | Released | License | Status | Unsafe | Why / alternatives |
|---|---|---|---|---|---|---|
| [windows](https://crates.io/crates/windows) | 0.101.0 | 2026-11-30 | MIT OR Apache-2.0 | Active, Microsoft | FFI; each call in a small safe wrapper in `candor-os-windows` | The one binding crate for the whole workspace (areas A-J), because C, D, E and H need COM. [windows-sys](https://crates.io/crates/windows-sys) 0.101.0 is not used directly. |
| [blake3](https://crates.io/crates/blake3) | 1.8.9 | 2026-12-01 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | Active | Assembly on x86_64 by default; `pure` feature forces Rust ([Cargo.toml](https://github.com/BLAKE3-team/BLAKE3/blob/master/Cargo.toml)); cargo-geiger in Phase 1 | **Rejected** to keep one hash: [sha2](https://crates.io/crates/sha2) 0.11.3 (SHA-256) is used for dedupe, manifest, audit and images. BLAKE3 is faster (unverified here; benchmark in Phase 1 if dedupe time exceeds its limit, and only then revisit). Also rejected [xxhash-rust](https://crates.io/crates/xxhash-rust) 0.8.21 (BSL-1.0), [twox-hash](https://crates.io/crates/twox-hash) 2.1.5 (MIT): not cryptographic. |
| [mft](https://crates.io/crates/mft) | 0.11.0 | 2026-12-05 | MIT/Apache-2.0 | Active | `#![forbid(unsafe_code)]` ([lib.rs](https://github.com/omerbenamram/mft/blob/master/src/lib.rs)) | Also deleted records (area H). Alternative [ntfs](https://crates.io/crates/ntfs) 0.4.0 (2023-06-13, MIT OR Apache-2.0, `forbid(unsafe_code)` in [lib.rs](https://github.com/ColinFinck/ntfs/blob/master/src/lib.rs), no compression support): no release since 2023. |
| [lnk](https://crates.io/crates/lnk) | 0.7.0 | 2026-12-18 | MIT | Active | No `forbid` in lib.rs; cargo-geiger in Phase 1 | Pure, OS-neutral, fuzzable. Rejected [parselnk](https://crates.io/crates/parselnk) 0.1.1 (2022-01-28) and COM. |

Test-only, all active: [proptest](https://crates.io/crates/proptest) 1.12.0 (2026-10-10) and [tempfile](https://crates.io/crates/tempfile) 3.27.0 (2026-03-11), both MIT OR Apache-2.0, unsafe: measure with cargo-geiger in Phase 1; [libfuzzer-sys](https://crates.io/crates/libfuzzer-sys) 0.4.13 (2026-06-04, (MIT OR Apache-2.0) AND NCSA, FFI to libFuzzer). Rejected walkers (std `read_dir` based, A.3.1): [walkdir](https://crates.io/crates/walkdir) 3.1.1 (2026-12-12, Unlicense OR MIT; option for Linux/macOS), [jwalk](https://crates.io/crates/jwalk) 0.9.0 (2026-08-05, MIT, rayon-parallel per [docs](https://docs.rs/jwalk/latest/jwalk/)), [ignore](https://crates.io/crates/ignore) 0.4.35 (2026-11-22, Unlicense OR MIT). Deferred: [usn-journal-rs](https://crates.io/crates/usn-journal-rs) 0.5.0 (2026-10-13, MIT; USN and MFT enumeration per [docs](https://docs.rs/usn-journal-rs/latest/usn_journal_rs/)). Threads: a small std thread pool; rayon only if measured to help.

For a C# developer: crates are like NuGet packages, but cargo features switch code at compile time (for example the `windows` crate enables one feature per Windows API area).

### A.5 Administrator rights

| Operation | Admin? | Why |
|---|---|---|
| Walk, sizes, hashing, shortcuts, empty folders | No | Unreadable paths become `AccessDenied` issues. |
| Fast MFT scan | Yes | Volume handles need admin ([CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)); runs only in `candor-elevated`, on request. |
| Backup semantics to read others' folders | Not used | With `SE_BACKUP_NAME` and `SE_RESTORE_NAME` it overrides security checks (same page); Candor does not bypass ACLs. |

### A.6 Tests (never real user data or the system drive)

- Test root: `candor-testkit` reads `CANDOR_TEST_ROOT` and refuses any root on the system volume (volume serial check), so a default `tempfile` directory under `%TEMP%` on C: is refused, not silently used. Locally D: qualifies. In CI the test job first creates and mounts a small VHDX (`New-VHD` and `Mount-VHD`, or `diskpart` `create vdisk` if the Hyper-V module is missing on the image: unverified, checked in Phase 1; hosted agents run as administrator, see "Continuous integration"), formats it NTFS, and sets `CANDOR_TEST_ROOT` to it; temp trees are created with `tempfile::Builder::tempdir_in(CANDOR_TEST_ROOT)`, never `tempfile::tempdir()`.
- Unit: aggregation, top-K, `LastAccessPolicy` per MS-FSA bit pattern, age with a fake clock, duplicates over a fake `ContentReader`, empty-folder states, shortcut classes, issues, node size.
- Property (proptest), random trees with hard links, flags and issues: parent = sum of children; each file key once; order-independent totals; cancelled scan is a consistent subset; duplicate groups equal-size with distinct keys; no cloud node reaches `ContentReader`.
- Integration on temp trees: hard links, junction, symlink (skipped with reason if not permitted), `compact /c` and `/exe` files, sparse file, path over 260 characters, deny-ACE folder (must be reported), nested empty folders, `.lnk` to present and missing targets, last access unchanged after scan and hashing, allocated size cross-checked with `GetCompressedFileSizeW` (Explorer check manual).
- Cloud: no OneDrive; a test sync root registered by candor-testkit through the Cloud Files API ([`CfRegisterSyncRoot`](https://learn.microsoft.com/windows/win32/api/cfapi/nf-cfapi-cfregistersyncroot); details researched in Phase 1) on the test volume, until then synthetic attributes and a fake sync-root lookup. A test asserts that a fully local file inside the root gets the rule-7 warning.
- MFT: NTFS image files built with `mkntfs -F` ("even if the specified device is not a block special device", [mkntfs](https://manpages.debian.org/testing/ntfs-3g/mkntfs.8.en.html)) in a Linux container (populating it, e.g. via ntfs-3g, unverified); read via `BlockSource`; results must equal the builder's manifest. No admin.
- Fuzz: `.lnk` and MFT record/run-list parsing. cargo-fuzz works "only on Unix-like operating systems (not Windows)" and needs nightly ([cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)), so it runs in a Linux container or CI job; the corpus replays as Windows tests.
- Performance: synthetic tree; time, peak working set, CPU vs the limits and formula A.4.4.

#### Sources

- Last access: [MS-FSA product behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/4e3695bd-7574-4f24-a223-b4679c065b63), [fsutil behavior](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior), [SetFileTime](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfiletime)
- Sizes: [GetCompressedFileSizeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getcompressedfilesizew), [GetDiskFreeSpaceW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdiskfreespacew), [Sparse files](https://learn.microsoft.com/en-us/windows/win32/fileio/sparse-files), [compact](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/compact), [Compact OS](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/compact-os)
- Attributes and cloud: [File attribute constants](https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants), [Reparse point tags](https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-point-tags), [Cloud sync engine](https://learn.microsoft.com/en-us/windows/win32/cfapi/build-a-cloud-file-sync-engine), [CfGetPlaceholderStateFromFindData](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfgetplaceholderstatefromfinddata)
- Identity and enumeration: [BY_HANDLE_FILE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information), [FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info), [FILE_ID_BOTH_DIR_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_both_dir_info), [FILE_ID_EXTD_DIR_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_extd_dir_info), [FindFirstFileExW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findfirstfileexw), [WIN32_FIND_DATAW](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-win32_find_dataw), [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), [std DirEntry](https://doc.rust-lang.org/std/fs/struct.DirEntry.html)
- Paths and priority: [Naming files](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file), [Maximum path length](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation), [SetPriorityClass](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass), [SetThreadPriority](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadpriority), [FILE_IO_PRIORITY_HINT_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_io_priority_hint_info)
- MFT: [FSCTL_ENUM_USN_DATA](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_enum_usn_data), [USN_RECORD_V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2), [FSCTL_GET_NTFS_VOLUME_DATA](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_ntfs_volume_data), [mft README](https://github.com/omerbenamram/mft), [ntfs README](https://github.com/ColinFinck/ntfs), [mkntfs](https://manpages.debian.org/testing/ntfs-3g/mkntfs.8.en.html)
- Shortcuts: [IShellLink::Resolve](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-ishelllinkw-resolve), [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943), [lnk docs](https://docs.rs/lnk/latest/lnk/)
- Crates and tools: crates.io pages and API (checked 2026-12-19) and tool pages, linked in tables A.2 and A.4.6; [BLAKE3 Cargo.toml](https://github.com/BLAKE3-team/BLAKE3/blob/master/Cargo.toml), [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)

## B. Cleaning recommendations

**Feasibility: Partial.** Finding and sizing is reliable. Removal is limited on purpose: files in use are skipped, Windows components go only through Windows' tools (rule 4), and some items are report-only.

**Existing tools.**
- **Disk Cleanup** runs registered handlers; `/sageset:n` saves a selection and `/sagerun:n` runs it ([cleanmgr][bg1]).
- **Storage Sense** cleans temp files, the Recycle Bin and Downloads after N days and frees local copies of cloud files ([Storage Sense][bg2]).
- **Microsoft PC Manager**: not assessed; no official feature documentation found (unverified).
- **CCleaner** (commercial): in 2017 its signed 5.33 installer from the vendor's own servers carried malware ([Talos][bg4]); in 2018 version 5.45 was pulled because its monitoring could not be turned off ([CSO][bg5]).
- **BleachBit** defines its cleaners in declarative XML (CleanerML) with an XSD, OS filters, a `running` precondition and gettext translation ([CleanerML][bg6]).
- **kondo** finds build folders by project markers (`Cargo.toml`, `package.json`, `pom.xml`, `build.gradle`) ([source][bg7]).
- **npkill** warns that some installed apps need their `node_modules` ([npkill][bg9]).

### What we clean and how

Risk: S Safe, R Review (never pre-selected), A Advanced (OS mechanism only).

| Item | Risk | Dry run → action | Admin |
|---|---|---|---|
| `%TEMP%` | S | Files not modified for 7 days → quarantine; Disk Cleanup calls such temp files safe to delete ([cleanmgr][bg1]) | No |
| Windows-owned data (handlers on this machine, `reg query` 2026-12-19): Update Cleanup, Delivery Optimization Files, Thumbnail Cache, Windows Error Reporting Files, System error dump files, Previous Installations, D3D Shader Cache | A | Handlers under `HKLM\…\Explorer\VolumeCaches` implement `IEmptyVolumeCache` (`GetSpaceUsed`, `Purge`) ([doc][bg10]). We run `cleanmgr /sagerun:n` selecting only confirmed handlers; `/sageset` writes `StateFlagsNNNN` under that key, so we save and restore the old values. Calling handlers ourselves for a size dry run is documented only for Windows' manager (unverified; Phase 2 spike) | Yes |
| Thumbnail cache | A | The "Thumbnail Cache" handler, which is selected by default ([support][bg11]). We never delete `thumbcache_*.db` directly. That Explorer keeps them locked is (unverified) | (unverified) |
| WinSxS | A | `Dism.exe /Online /Cleanup-Image /AnalyzeComponentStore` (dry run: actual size, cleanup recommended) ([doc][bg12]) → `/StartComponentCleanup`. Deleting WinSxS files "may severely damage your system"; `/ResetBase` blocks uninstalling existing updates, so it is a separate choice ([doc][bg13]) | Yes |
| `SoftwareDistribution\Download` | A | Update Cleanup handler only. Microsoft's steps here are a troubleshooting reset that first stops `wuauserv` and `bits` ([doc][bg14]); we only report its size | Yes |
| Delivery Optimization | A | `Delete-DeliveryOptimizationCache -Force` (keeps pinned files). Docs: "Deletion can't be undone"; run elevated ([doc][bg15]) | Yes |
| `%LOCALAPPDATA%\CrashDumps` (the default LocalDumps folder ([doc][bg16])) | R | Quarantine. Dumps are evidence and are not regenerated | No |
| Browser caches | S | Chrome: `%LOCALAPPDATA%\Google\Chrome\User Data` ([Chromium][bg17]). Firefox: `…\Mozilla\Firefox\Profiles\*\cache2` ([BleachBit Firefox][bg18]). Cache folder names: [BleachBit Chrome][bg19]. Edge path (unverified). Read the `DiskCacheDir`/`UserDataDir` policies first ([1][bg20], [2][bg21]). Browser must be closed | No |
| Recycle Bin | R | `SHQueryRecycleBinW` gives size and count per drive ([doc][bg22]) → `SHEmptyRecycleBinW` with a drive root ([doc][bg23]). Permanent: own confirmation | No |
| `Windows\Installer`, `$PatchCache$` | report | Microsoft says the cache "should not be deleted"; missing files can force an OS rebuild ([KB][bg24]). Removing a product's baseline cache may later need the install media ([blog][bg25]). Supported limit: `MaxPatchCacheSize` (default 10%) ([doc][bg26]) | — |
| Old downloads | R | Folder from `SHGetKnownFolderPath(FOLDERID_Downloads)` ([doc][bg27]) → Recycle Bin. Show access and modification dates; access times may be stale (unverified) | No |
| Build folders | R | `bin`/`obj` next to `*.csproj`; `node_modules` next to `package.json`; `target` next to `Cargo.toml` or `pom.xml`; `build` next to `build.gradle(.kts)`. Never under Program Files, `%APPDATA%`, `%LOCALAPPDATA%\Programs` (npkill warning). Quarantine | No |
| Docker | R | `docker system df` shows reclaimable space ([doc][bg28]) → `docker system prune`. It removes stopped containers, unused networks, dangling images, build cache; `--volumes` only anonymous volumes ([doc][bg29]). Named volumes: report only | No |
| Android SDK / AVDs | R | `sdkmanager --uninstall <pkg>` ([doc][bg30]), `avdmanager delete avd -n <name>` ([doc][bg31]) | No |
| Hibernation file | A | `powercfg /hibernate off`, or `/size 0` then `/type reduced`. A reduced file "only supports hiberboot" (Fast Startup) ([doc][bg32]) | Expected; verify in Phase 2 |
| Page file | report | Backs crash dumps and the commit limit (RAM + page files); exhausting commit can freeze or crash programs ([doc][bg33]). Never suggest disabling it | — |
| Shadow storage | A | `vssadmin resize shadowstorage /For=C: /On=C: /MaxSize=<n>`, which "may cause shadow copies to disappear" ([doc][bg34]); also a recovery source for H.2 | Yes |

**Developer caches.** Each ecosystem's own command, rated S:

| Ecosystem | Dry run | Action |
|---|---|---|
| NuGet | `dotnet nuget locals all --list` | `dotnet nuget locals all --clear` ([doc][bg35]) |
| npm | `npm cache verify` | `npm cache clean --force` (`clean` requires `--force` by design) ([doc][bg36]) |
| pip | `pip cache info` | `pip cache purge` ([doc][bg37]) |
| Dart/Flutter | — | `dart pub cache clean` (Dart 2.14+) ([doc][bg38]) |
| Cargo | report only | Cargo 1.88+ cleans its own cache: downloads unused for 3 months, local files after 1 month ([Rust 1.88][bg39]) |
| Maven | size of `~/.m2/repository` | Quarantine when no `mvn`/`java` runs; `purge-local-repository` is per project and re-resolves by default ([doc][bg40]) |
| Gradle | report | Gradle cleans `caches` automatically when its daemon stops ([doc][bg41]); optional quarantine |

### OS interfaces

- **Files in use:** Restart Manager `RmStartSession` → `RmRegisterResources` → `RmGetList` (processes using the files) → `RmEndSession` ([1][bg42], [2][bg43]); never `RmShutdown`.
- **Before/after:** `GetDiskFreeSpaceExW`, using `lpTotalNumberOfFreeBytes`; the caller's value can be lower under quotas ([doc][bg44]).
- **Cloud files (spec rule 7):** skip anything with `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, which means "not fully present locally" ([doc][bg45]).
- **OS tools:** run by absolute `%SystemRoot%` path with fixed arguments; exit code and output go to the audit log.

### Crates (B, rule format, quarantine; checked on crates.io 2026-12-19)

"forbid" means `lib.rs` declares `#![forbid(unsafe_code)]`. "geiger" means: measure with cargo-geiger in Phase 1.

| Crate | Version | Released | License | Status | Unsafe | Use / note |
|---|---|---|---|---|---|---|
| [windows][bg46] | 0.101.0 | 2026-11-30 | MIT/Apache-2.0 | Microsoft, active | FFI (every call) | Win32/COM, only in `candor-os-windows` |
| [toml][bg47] | 1.2.3 | 2026-11-25 | MIT/Apache-2.0 | active | forbid ([src][bg48]) | Rule files |
| [serde][bg49] / [serde_json][bg50] | 1.0.230 / 1.0.157 | 2026-12-08 / 12-07 | MIT/Apache-2.0 | active | geiger | Rule and manifest models |
| [schemars][bg51] | 1.2.3 | 2026-10-12 | MIT | active | forbid ([src][bg52]) | Generates the JSON Schema from the Rust types |
| [jsonschema][bg53] | 0.66.1 | 2026-12-14 | MIT | active | geiger | Validates rules in CI and at load |
| [globset][bg54] | 0.4.22 | 2026-11-22 | Unlicense/MIT | active | geiger | Globs |
| [sha2][bg55] | 0.11.3 | 2026-11-30 | MIT/Apache-2.0 | active | geiger | SHA-256 manifest hashes |
| [proptest][bg57], [tempfile][bg58] (dev) | 1.12.0 / 3.27.0 | 2026-10-10 / 03-11 | MIT/Apache-2.0 | active | geiger | Property tests, temp trees |
| [trash][bg59] | 5.4.2 | 2026-12-13 | MIT | **unmaintained**, final release ([README][bg60]) | uses unsafe | Rejected; we use its Windows code as a reference |

### Design notes

- **Plan, confirm, execute.** A scan builds a read-only `CleanupPlan` (path, size, rule id, risk, reason, action) (rule 1); the user confirms that list (rule 2); a dry run prints it with no executor (rule 3); for OS tools it shows the analysis output and exact command line.
- **Never touched (rule 5):** exclusion-list paths and rule ids (checked after matching and again before acting), reparse-point targets, files in use (skipped and reported), anything no rule matches (no plan line is ever made without a rule id), and system files, which only Advanced OS tools (DISM, Disk Cleanup handlers, Delivery Optimization) may change.
- **Protected-path policy** (used by the executor and by `candor-elevated`): a fixed, built-in list that the user cannot shrink, checked on the final, fully resolved path just before each action. It holds `%SystemRoot%` (and its `WinSxS`), `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%` except the rule-named cache folders under it, the volume roots, `System Volume Information`, `$Recycle.Bin` of other users, the page, hibernation and swap files, and every user profile other than the current one. A file rule that resolves into the list is refused and logged; only `OsCommand` actions reach these areas. Rule files are also rejected at load if a glob root lies in the list (unless it names one of the allowed cache folders).
- **Benefit (rule 10):** expected bytes per line; free-space change recorded after the run; same-volume quarantine shows "0 bytes freed until purge".
- **Scheduled cleaning** runs Safe rules only, and only when enabled.
- *For a C# developer:* the action kind is a data-carrying `enum` (`Quarantine`, `Recycle`, `OsCommand { program, args }`, `ReportOnly`); `match` must cover every variant, so no forgotten `default:`. The Restart Manager session calls `RmEndSession` in `Drop`: `IDisposable` without `using`.

**Admin.** Not needed for user caches, build folders, Downloads or the Recycle Bin. Needed for DISM (run "from an elevated command prompt", [WinSxS cleanup](https://learn.microsoft.com/windows-hardware/manufacture/desktop/clean-up-the-winsxs-folder)), Delivery Optimization ("Run this cmdlet from an elevated PowerShell session", [Delete-DeliveryOptimizationCache](https://learn.microsoft.com/powershell/module/deliveryoptimization/delete-deliveryoptimizationcache)), and probably system Disk Cleanup handlers (and the HKLM profile values), `vssadmin delete shadows` and `powercfg /hibernate` (all three unverified: the [vssadmin](https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin) page does not state it; Phase 2 probes each as a standard user). These run in `candor-elevated`, one operation per elevation, with the reason shown first (rule 8).

**Tests.** Unit: markers, age filters, exact argument lists, totals. Proptest on `tempfile` trees: no match outside roots, on excluded paths, through reparse points, or on a `bin` without a marker. A golden tree per rule; a held-open handle must cause a skip. OS commands use a fake runner that records arguments; real DISM/cleanmgr runs only in an opt-in VM job. Known folders come from an injected trait, so tests never see the real profile.

## G. Privacy cleaning

**Feasibility: Partial.** Removing a whole store with the browser closed is reliable; selective edits (history without bookmarks) depend on browser SQLite schemas that change between versions; overwriting cannot be guaranteed on SSDs. Every item is off by default, a separate opt-in, and the confirmation states first what will be lost.

| Item | Where | What is lost / limits |
|---|---|---|
| Cookies | Chromium `<profile>\Network\Cookies`, Firefox `cookies.sqlite` ([Chrome][bg19], [Firefox][bg18]) | Sign-outs (cookies store "login information", per BleachBit) |
| History | Chromium `History`. Firefox `places.sqlite` holds history **and bookmarks** ([Places][bg62]) | Deleting it loses bookmarks; BleachBit edits it with a dedicated command |
| Form data | Chromium `Web Data` (BleachBit edits it selectively), Firefox `formhistory.sqlite` | Autofill entries. What else `Web Data` holds is (unverified) |
| Recent lists | `SHAddToRecentDocs(NULL)` "clear[s] all usage data" ([doc][bg63]). Jump Lists: `IApplicationDestinations::RemoveAllDestinations` per app; pinned items stay ([doc][bg64]) | Recent and Frequent entries |

**Existing tools (G).**
- **Browser built-in clearing (Chrome desktop):** "Delete browsing data" removes history, cookies and site data, cached files, download history (the files stay), autofill form data, site settings and hosted app data, over a chosen time range such as "Last hour" or "All time" ([Chrome Help](https://support.google.com/chrome/answer/2392709?hl=en&co=GENIE.Platform%3DDesktop)). It is selective and schema-safe because the browser does it. Edge and Firefox equivalents: (unverified; check their help pages in Phase 5).
- **BleachBit:** the Chrome cleaner offers separate options for cache, cookies, form history, history, session, site data, passwords (the only one with a warning), vacuum and more ([google_chrome.xml][bg19]); Firefox has its own cleaner ([firefox.xml][bg18]). It edits some SQLite stores in place (see the table).
- **CCleaner:** Custom Clean removes browser cookies "except those in the Cookies to Keep column", and that list holds cookies from sites the user wants to stay signed in to ([CCleaner support](https://support.ccleaner.com/articles/en_US/Master_Article/select-cookies-to-clean-with-ccleaner-for-windows)). Its 2017 and 2018 trust incidents are in B.
- **Windows activity history:** Settings > Privacy & security > Activity history > Clear history (Windows 11), or Settings > Privacy > Activity history > Clear (Windows 10). It deletes the history stored on the PC; cloud data synced before the January 2024 updates can also be cleared, otherwise it is deleted within 30 days of the last sync ([Microsoft Support](https://support.microsoft.com/windows/privacy/windows-activity-history-and-your-privacy)). Candor links to this page rather than reimplementing it.

What Candor adds: one confirmed list across browsers and Windows recent lists, with "what is lost" stated first, and a "keep" list like CCleaner's for cookies.

**Design.** Default: open the browser's own clear-data page and explain each choice. Native: whole-file quarantine only where the file holds just that data (cookies), browser closed. Selective SQLite edits: Phase 5 spike on fixture profiles; candidate [rusqlite][bg65] 0.44.0, 2026-12-10, MIT, bundles C SQLite (unsafe FFI). No admin needed.

**Secure deletion: its limits, stated in the interface.**
- NIST SP 800-88 Rev. 1 says flash devices "may contain spare cells and perform wear levelling", and that overwriting them "may not sanitize the data in unmapped physical media" ([Rev. 1][bg66]). Rev. 2 (September 2025) supersedes it ([Rev. 2][bg67]); whether it repeats this text is (unverified).
- NTFS: the copy-on-write VSS provider saves blocks to the diff area before they change ([VSS][bg68]), so shadow copies keep old data. MFT-resident data and `$LogFile` copies: (unverified; H fixtures will confirm).
- So overwrite is offered only on drives reported as HDD (F); on SSDs we recommend full-disk encryption or the drive's sanitize command. `cipher /w:<dir>` "removes data from available unused disk space on the entire volume" ([doc][bg69]), with the same SSD caveat.

**Tests.** Synthetic `candor-testkit` profiles: a running browser blocks the action; `places.sqlite` never matches a whole-file rule; overwrite runs only on a VHDX.

## Cleaning rule format

**TOML, validated by a JSON Schema that `schemars` generates from the Rust types.**

Not CleanerML ([doc][bg6]): XML adds a second parser and XSD toolchain, mixes display text into rules, and its free `command`s (such as `process`) exceed what we allow. We keep its OS filters, `running` preconditions, glob/walk search and separate translations. TOML, unlike JSON, allows comments.

*For a C# developer:* `serde` derives replace `System.Text.Json` attributes. Loading returns `Result<RuleSet, RuleError>` that lists every bad field, instead of throwing. Optional fields are `Option<T>`; there is no null.

Fields: `schema` (unknown majors rejected); `id`, `version` (semver); `title`/`description`/`benefit` (translation keys); `risk` (`advanced` must use `os-command`); `os`, `min_build`; `detect` (`roots` such as `{env:TEMP}` or `{known:Downloads}`, globs, `kind` = files/dirs/project-artifact, `markers`); `preconditions` (`processes_not_running`, `not_in_use`, `older_than_days`, `skip_cloud_placeholders`, always true); `action.kind` = quarantine/recycle/os-command (`program`, exact `args`, `dry_run_args`, `needs_admin`)/report-only; `measure`; `references` (at least one).

```toml
schema = 1
ruleset = { id = "candor.windows.core", version = "1.3.0" }

[[rule]]
id = "win.user-temp"
version = "1.1.0"
title = "rule.win_user_temp.title"
description = "rule.win_user_temp.description"
benefit = "rule.win_user_temp.benefit"
risk = "safe"
os = ["windows"]
min_build = 10240

[rule.detect]
roots = ["{env:TEMP}"]
kind = "files"
include = ["**/*"]
follow_reparse_points = false

[rule.preconditions]
older_than_days = 7
not_in_use = true
skip_cloud_placeholders = true

[rule.action]
kind = "quarantine"

[rule.measure]
expected = "allocated-size"
verify = "free-space-delta"

[[rule.references]]
url = "https://learn.microsoft.com/windows-server/administration/windows-commands/cleanmgr"
note = "Temp files not modified within the last week can be deleted safely"
```

**Testing.** A golden tree per rule (`rules/tests/<id>/tree.toml`: files, sizes, ages, expected matches), built by `candor-testkit` in a temp dir; schema validation of every file in `/rules`; a lint rejecting rules without references, non-`os-command` `advanced` rules, and absolute paths outside known roots; property tests as in B.

**Versioning.** Semver per rule-set plus `CHANGELOG.md` (major: schema or meaning change; minor: new rule; patch: fix). History (I) records the rule id and version behind every removal.

## Quarantine, Recycle Bin and undo

**Feasibility: Partial.** A standard user can restore content, times, attributes, streams and DACL; a foreign owner or the SACL needs privileges; hard links are partly handled (below).

**Store.** One store per volume, `<root>\.candor-quarantine\<session>\`, hidden, with an ACL for the user and SYSTEM only.
Moving in is a same-volume rename (`MoveFileExW` without `MOVEFILE_COPY_ALLOWED`, which would copy and delete ([doc][bg70])). The interface says: **items quarantined on the same disk free no space until the quarantine is purged** (rule 6).

**Manifest** (`manifest.jsonl`, one line per item):
- path, file id, size, allocated size, SHA-256, created/modified/accessed times, attributes;
- SDDL from `GetNamedSecurityInfoW` → `ConvertSecurityDescriptorToStringSecurityDescriptorW` ([1][bg71], [2][bg72]). Reading the SACL needs `SE_SECURITY_NAME`, so it is captured only when elevated;
- alternate streams from `FindFirstStreamW` ([doc][bg73]), including `Zone.Identifier` (`[ZoneTransfer] ZoneId=3`) ([doc][bg74]);
- link count (`nNumberOfLinks` ([doc][bg75])). With more than one link, quarantine only if every link is in the plan, else report;
- reparse points, opened with `FILE_FLAG_OPEN_REPARSE_POINT` ([doc][bg76]). We move the link itself, never its target.

**Restore.**
1. Rename or copy back. If the original path is now taken, refuse and offer "restore as copy".
2. Apply `SetFileTime` (the handle needs `FILE_WRITE_ATTRIBUTES` ([doc][bg77])), then `SetFileAttributesW`, then `SetNamedSecurityInfoW`.
3. Owner needs `WRITE_OWNER` or `SE_TAKE_OWNERSHIP_NAME`; without `SeRestorePrivilege` the owner SID must be in the caller's token; SACL needs `SE_SECURITY_NAME` ([doc][bg78], [privileges][bg79]). Such cases go to `candor-elevated` with the reason shown.
4. Re-hash and compare with the manifest. Any difference is reported.

**Recycle Bin.** `SHFileOperation` was "replaced in Windows Vista by `IFileOperation`" ([doc][bg80]). `FOFX_RECYCLEONDELETE` (Windows 8 and later) sends deletes to the Recycle Bin ([doc][bg81]). The `trash` crate's source says `IFileOperation::DeleteItem` deletes permanently when it cannot recycle (e.g. network shares), so it uses `ITransferSource::RecycleItem` ([source][bg82], [doc][bg83]). We adopt `RecycleItem` and test that claim in Phase 2.

**Purge and retention.** Purge is its own confirmation, showing bytes freed and that it cannot be undone. Retention 30 days (proposal); expired sessions are offered for purge, never purged silently. Permanent delete without quarantine is a separate explicit choice (rule 6).

**Crash safety.** Write-ahead journal per session, flushed after every record: `intent` (whole plan); per item `moving`, rename with `MOVEFILE_WRITE_THROUGH`, `moved`; then `committed`. At next start an unfinished session offers **resume** or **roll back**; for `moving` records we check which copy exists. Journal and manifest are one file.

*For a C# developer:* steps return `Result` rather than relying on `try/finally`; the journal survives even a killed process.

**Tests.** Round trip on temp trees (hash, times, attributes, streams, DACL identical); process kill at each journal step, then resume and roll back; proptest: no sequence of quarantine/restore/purge loses a file without a record; owner/SACL cases only in the elevated CI job on a VHDX.

#### Sources

Each label links to the page cited where it is used: [bg1] · [bg2] · [bg4] · [bg5] · [bg6] · [bg7] · [bg9] · [bg10] · [bg11] · [bg12] · [bg13] · [bg14] · [bg15] · [bg16] · [bg17] · [bg18] · [bg19] · [bg20] · [bg21] · [bg22] · [bg23] · [bg24] · [bg25] · [bg26] · [bg27] · [bg28] · [bg29] · [bg30] · [bg31] · [bg32] · [bg33] · [bg34] · [bg35] · [bg36] · [bg37] · [bg38] · [bg39] · [bg40] · [bg41] · [bg42] · [bg43] · [bg44] · [bg45] · [bg46] · [bg47] · [bg48] · [bg49] · [bg50] · [bg51] · [bg52] · [bg53] · [bg54] · [bg55] · [bg57] · [bg58] · [bg59] · [bg60] · [bg62] · [bg63] · [bg64] · [bg65] · [bg66] · [bg67] · [bg68] · [bg69] · [bg70] · [bg71] · [bg72] · [bg73] · [bg74] · [bg75] · [bg76] · [bg77] · [bg78] · [bg79] · [bg80] · [bg81] · [bg82] · [bg83].

[bg1]: https://learn.microsoft.com/windows-server/administration/windows-commands/cleanmgr
[bg2]: https://learn.microsoft.com/windows/configuration/storage/storage-sense
[bg4]: https://blog.talosintelligence.com/avast-distributes-malware/
[bg5]: https://www.csoonline.com/article/3294784/avast-pulls-ccleaner-version-that-lacked-privacy-options-after-backlash.html
[bg6]: https://docs.bleachbit.org/doc/cleanerml.html
[bg7]: https://github.com/tbillington/kondo/blob/master/kondo-lib/src/lib.rs
[bg9]: https://github.com/voidcosmos/npkill
[bg10]: https://learn.microsoft.com/windows/win32/lwef/disk-cleanup
[bg11]: https://support.microsoft.com/windows/disk-cleanup-in-windows-8a96ff42-5751-39ad-23d6-434b4d5b9a68
[bg12]: https://learn.microsoft.com/windows-hardware/manufacture/desktop/determine-the-actual-size-of-the-winsxs-folder
[bg13]: https://learn.microsoft.com/windows-hardware/manufacture/desktop/clean-up-the-winsxs-folder
[bg14]: https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/additional-resources-for-windows-update
[bg15]: https://learn.microsoft.com/powershell/module/deliveryoptimization/delete-deliveryoptimizationcache
[bg16]: https://learn.microsoft.com/windows/win32/wer/collecting-user-mode-dumps
[bg17]: https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md
[bg18]: https://github.com/bleachbit/bleachbit/blob/master/cleaners/firefox.xml
[bg19]: https://github.com/bleachbit/bleachbit/blob/master/cleaners/google_chrome.xml
[bg20]: https://learn.microsoft.com/deployedge/microsoft-edge-browser-policies/diskcachedir
[bg21]: https://learn.microsoft.com/deployedge/microsoft-edge-browser-policies/userdatadir
[bg22]: https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-shqueryrecyclebinw
[bg23]: https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-shemptyrecyclebinw
[bg24]: https://learn.microsoft.com/troubleshoot/windows-client/deployment/missing-windows-installer-cache
[bg25]: https://devblogs.microsoft.com/setup/the-patch-cache-and-freeing-space/
[bg26]: https://learn.microsoft.com/windows/win32/msi/maxpatchcachesize
[bg27]: https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath
[bg28]: https://docs.docker.com/reference/cli/docker/system/df/
[bg29]: https://docs.docker.com/reference/cli/docker/system/prune/
[bg30]: https://developer.android.com/tools/sdkmanager
[bg31]: https://developer.android.com/tools/avdmanager
[bg32]: https://learn.microsoft.com/windows-hardware/design/device-experiences/powercfg-command-line-options
[bg33]: https://learn.microsoft.com/troubleshoot/windows-client/performance/introduction-to-the-page-file
[bg34]: https://learn.microsoft.com/windows-server/administration/windows-commands/vssadmin-resize-shadowstorage
[bg35]: https://learn.microsoft.com/dotnet/core/tools/dotnet-nuget-locals
[bg36]: https://docs.npmjs.com/cli/v11/commands/npm-cache
[bg37]: https://pip.pypa.io/en/stable/cli/pip_cache/
[bg38]: https://dart.dev/tools/pub/cmd/pub-cache
[bg39]: https://blog.rust-lang.org/2025/06/26/Rust-1.88.0/
[bg40]: https://maven.apache.org/plugins/maven-dependency-plugin/purge-local-repository-mojo.html
[bg41]: https://docs.gradle.org/current/userguide/directory_layout.html
[bg42]: https://learn.microsoft.com/windows/win32/api/restartmanager/nf-restartmanager-rmgetlist
[bg43]: https://learn.microsoft.com/windows/win32/rstmgr/using-restart-manager-with-a-secondary-installer
[bg44]: https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw
[bg45]: https://learn.microsoft.com/windows/win32/fileio/file-attribute-constants
[bg46]: https://crates.io/crates/windows
[bg47]: https://crates.io/crates/toml
[bg48]: https://github.com/toml-rs/toml/blob/main/crates/toml/src/lib.rs
[bg49]: https://crates.io/crates/serde
[bg50]: https://crates.io/crates/serde_json
[bg51]: https://crates.io/crates/schemars
[bg52]: https://github.com/GREsau/schemars/blob/master/schemars/src/lib.rs
[bg53]: https://crates.io/crates/jsonschema
[bg54]: https://crates.io/crates/globset
[bg55]: https://crates.io/crates/sha2
[bg57]: https://crates.io/crates/proptest
[bg58]: https://crates.io/crates/tempfile
[bg59]: https://crates.io/crates/trash
[bg60]: https://github.com/Byron/trash-rs
[bg62]: https://firefox-source-docs.mozilla.org/browser/places/index.html
[bg63]: https://learn.microsoft.com/windows/win32/api/shlobj_core/nf-shlobj_core-shaddtorecentdocs
[bg64]: https://learn.microsoft.com/windows/win32/api/shobjidl_core/nf-shobjidl_core-iapplicationdestinations-removealldestinations
[bg65]: https://crates.io/crates/rusqlite
[bg66]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r1.pdf
[bg67]: https://csrc.nist.gov/pubs/sp/800/88/r2/final
[bg68]: https://learn.microsoft.com/windows-server/storage/file-server/volume-shadow-copy-service
[bg69]: https://learn.microsoft.com/windows-server/administration/windows-commands/cipher
[bg70]: https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw
[bg71]: https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-getnamedsecurityinfow
[bg72]: https://learn.microsoft.com/windows/win32/api/sddl/nf-sddl-convertsecuritydescriptortostringsecuritydescriptorw
[bg73]: https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirststreamw
[bg74]: https://learn.microsoft.com/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8
[bg75]: https://learn.microsoft.com/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information
[bg76]: https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
[bg77]: https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-setfiletime
[bg78]: https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow
[bg79]: https://learn.microsoft.com/windows/win32/secauthz/privilege-constants
[bg80]: https://learn.microsoft.com/windows/win32/api/shellapi/nf-shellapi-shfileoperationw
[bg81]: https://learn.microsoft.com/windows/win32/api/shobjidl_core/nf-shobjidl_core-ifileoperation-setoperationflags
[bg82]: https://github.com/Byron/trash-rs/blob/master/src/windows.rs
[bg83]: https://learn.microsoft.com/windows/win32/api/shobjidl_core/nf-shobjidl_core-itransfersource-recycleitem

## C. RAM and live resources

Scope: per-process and per-application memory, CPU, I/O, network, GPU; reconciled totals; sampling; a growth flag; explanations. Phase 1, read-only, CLI. Nothing here changes another process.

### C.1 Feasibility

| # | Capability | Verdict | Limits / reason |
|---|---|---|---|
| C1 | Memory per process | Reliable | Protected processes refuse `PROCESS_QUERY_INFORMATION` ([access rights][par]): no per-page detail for them; summary numbers come from PDH (C.3). |
| C2 | System totals that reconcile | Partial | Totals match the OS sources exactly. The process sum never equals "in use"; the gap is shown as named lines plus an explicit "not attributed" remainder. |
| C3 | Group processes into applications | Partial | Heuristic: services, packaged apps, parent trees documented; browsers inferred. Each group states why. |
| C4 | CPU per process | Reliable | `GetProcessTimes` deltas. |
| C5 | Disk activity per process | Partial | Without admin only `GetProcessIoCounters`, which counts all I/O, not only disk. True disk I/O needs a kernel ETW session (admin). |
| C6 | Network per process | Partial | Without admin: connections with owning PID, no bytes. Bytes need ETW (admin or Performance Log Users). |
| C7 | GPU per process | Partial | WDDM 2.0+ driver; PDH "GPU Engine" counters with undocumented instance names. |
| C8 | Sampling, trends, growth flag | Reliable | Method is reliable; the flag is a statistical signal worded "keeps growing", never "leaks". |
| C9 | Explanation and advice | Reliable | Report and explain. No booster (C.8). |

### C.2 Existing tools

| Tool | What it does | Lesson for Candor |
|---|---|---|
| Task Manager | Per-process memory, CPU, disk, network, GPU; counters map to `PROCESS_MEMORY_COUNTERS_EX` and PDH ([mapping][mpi]); GPU from the graphics kernel ([DirectX blog][gpublog]). | Numbers must be comparable. |
| Resource Monitor | Per-process disk and network activity views ([archive blog][resmon]). | Bytes per process need tracing. |
| Process Explorer | Process tree, handles, DLLs ([Sysinternals][procexp]). | Tree as default grouping view. |
| System Informer | Open-source (MIT) monitor: graphs, connections, disk access ([README][si]). | Feature reference. |
| RAMMap | Physical memory by use type, paging list, standby priority, file ([Sysinternals][rammap]). | Model for "where is RAM". Admin need not stated (unverified). |
| VMMap | One process's committed memory by type ([Sysinternals][vmmap]). | Linked for deep dives. |
| Performance Monitor | Same counters ([mapping][mpi]). | Same source (PDH). |

### C.3 Per-process memory: what each number means

| Number | Source | Meaning (Microsoft) | Task Manager ([mapping][mpi]) |
|---|---|---|---|
| Working set | `WorkingSetSize` | Resident pageable pages, shared pages included ([Working Set][ws]) | "Working Set (Memory)" |
| Private working set | `PrivateWorkingSetSize` (EX2) or PDH `Process\Working Set - Private` | "current private working set size" ([EX2][ex2]) | "Private Working Set" |
| Commit charge (private bytes) | `PrivateUsage` = `PagefileUsage` | "total amount of private memory that the memory manager has committed" ([EX2][ex2]) | "Commit Size" |
| Pool quota | `QuotaPagedPoolUsage`, `QuotaNonPagedPoolUsage` | Kernel pool charged to the process | "Paged Pool", "NP Pool" |
| Per-page detail | `QueryWorkingSetEx` | Per-page attributes; needs `PROCESS_QUERY_INFORMATION` ([doc][qwse]) | none |

- `GetProcessMemoryInfo` needs only `PROCESS_QUERY_LIMITED_INFORMATION` and accepts EX and EX2 ([doc][gpmi]). EX2 needs Windows 10 22H2 or Windows 11 22H2 with the September 2023 cumulative update ([EX2][ex2]); older builds get private working set from PDH.
- Default column: **private working set**. Task Manager's current label "Memory (active private working set)" has no Microsoft definition we found (unverified); Phase 1 compares with it and records the result.
- Growth analysis uses **commit charge**: the memory manager trims working sets itself ([Working Set][ws]), so working set reflects OS decisions as much as the program's.
- Fallback when a process cannot be opened: PDH `Process(*)`. Measured non-elevated on the dev machine (2026-12-19): 567 instances returned "Working Set - Private", `lsass` included. Instance names are image names; PIDs come from the `ID Process` counter (verify in Phase 1).
- Process key = (PID, start time), because PIDs are reused; Microsoft added a `SequenceNumber` for this on build 26100.4770+ ([NtQuerySystemInformation][ntqsi]).

### C.4 System totals, and why the process sum differs

Sources, all without admin:
- `GlobalMemoryStatusEx`: total and available physical memory.
- `GetPerformanceInfo` ([PERFORMANCE_INFORMATION][pi]): `CommitTotal`, `CommitLimit`, `PhysicalAvailable` (standby + free + zero lists), `SystemCache` (standby + system working set), `KernelPaged`, `KernelNonpaged`.
- PDH `Memory` list counters: Modified Page List Bytes, Free & Zero Page List Bytes, Standby Cache Reserve/Normal Priority/Code Bytes ([mapping][mpi]). Modified and free/zero read non-elevated here (2026-12-19). Counter names are **localized** (Portuguese here; English paths failed in `typeperf`), so paths go through `PdhAddEnglishCounterW`, with the documented wildcard-expansion steps ([doc][pdhe]).
- Not used: `NtQuerySystemInformation` memory-list classes. Microsoft says the function "may be altered or unavailable" and does not document those classes ([doc][ntqsi]).

Commit vs physical: `CommitTotal` changes at commit, but "the physical memory is not charged until the pages are accessed" ([PERFORMANCE_INFORMATION][pi]). Shown as two separate bars.

Compression: Windows 10's compression store "lives in the System process's working set" ([build 10525 blog][b10525]). A "Memory Compression" process is visible non-elevated on the dev machine (`Get-Process`, 2026-12-19). It is its own line, "compressed memory store".

| Reconciliation line | Source |
|---|---|
| Physical total | `PhysicalTotal` |
| Available (standby + free + zero) | `PhysicalAvailable`, split by PDH |
| Modified list | PDH |
| Sum of process private working sets | C.3 |
| Compressed memory store | Memory Compression working set |
| Kernel paged + nonpaged pool | `KernelPaged`, `KernelNonpaged` |
| Not attributed to a process | Total minus the lines above: shared pages, system working set, driver-locked and hardware-reserved memory; not separable without admin (which part dominates is unverified) |

Why the sum differs: shared pages sit in every working set that maps them ([Working Set][ws]); pools and system cache belong to no process ([PERFORMANCE_INFORMATION][pi]). Candor sums **private** working sets; a test asserts the lines sum to the total exactly. Next to "Available", the report quotes Microsoft: "Standby pages are essentially cache" ([Ask Perf][askperf]).

### C.5 Grouping processes into applications

First matching rule wins; the reason is stored on the group.
1. **Services**: `EnumServicesStatusEx` gives `SERVICE_STATUS_PROCESS.dwProcessId` ([doc][ssp]). A shared host (`SERVICE_WIN32_SHARE_PROCESS`, e.g. `svchost.exe`) is labelled with all its services; its memory is not split per service (no API does that; we say so).
2. **Packaged apps**: `GetApplicationUserModelId` with `PROCESS_QUERY_LIMITED_INFORMATION`; `APPMODEL_ERROR_NO_APPLICATION` means desktop app ([doc][aumid]).
3. **Parent tree**: Toolhelp `th32ParentProcessID` ([doc][pe32]); a link counts only if the parent started first (PID reuse guard). Children with the root's image path join it. This covers Chromium-style browsers: one browser process plus renderer, GPU and utility processes ([Chromium][chromium]).
4. Otherwise a single-process group.

Job objects are not used: without a job handle `IsProcessInJob` only answers yes/no, and a handle needs the job's name ([doc][ipij]).

> For a C# developer: groups are values built from a snapshot, with parent links as PIDs in a map, not object references; Rust ownership makes cyclic object graphs awkward.

### C.6 CPU, I/O, network, GPU

| Metric | Interface | Admin | Limits |
|---|---|---|---|
| CPU % | `GetProcessTimes`: kernel + user time in 100 ns units, summed over threads, can exceed wall time ([doc][gpt]); % = delta / (interval x logical CPUs) | No | Needs `PROCESS_QUERY_LIMITED_INFORMATION`; PDH fallback |
| I/O | `GetProcessIoCounters`: "all I/O operations" ([doc][gpio], [IO_COUNTERS][ioc]) | No | Labelled "I/O (all kinds)", not disk. Kernel disk tracing: "Only users with administrative privileges and services running as LocalSystem can control an NT Kernel Logger session" ([StartTrace][st]) |
| Connections | `GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_*` ([doc][getx]); UDP table: check in Phase 1 | No | No bytes |
| Network bytes | ETW Microsoft-Windows-Kernel-Network: its manifest here lists "Data sent." / "Data received." for TCP and UDP (`wevtutil gp`, 2026-12-19); PID and size fields unverified | Yes: admin, Performance Log Users or service account ([StartTrace][st]) | Microsoft asks to avoid ETW sessions on customer machines unless needed ([StartTrace][st]). Opt-in, time-limited, `candor-elevated`; not Phase 1 |
| Rejected | `GetPerTcpConnectionEStats` needs `SetPerTcpConnectionEStats`, elevated admin only ([doc][estats]) | Yes | Changes TCP statistics state: breaks rule 1 |
| GPU | PDH `GPU Engine(*)\Utilization Percentage`, `GPU Process Memory(*)`; names like `pid_10168_luid_..._engtype_3D` (seen non-elevated here, 2026-12-19). Task Manager uses the busiest engine; WDDM 2.0+ ([DirectX blog][gpublog]) | No | Name format undocumented; Microsoft staff advise enumerating, not guessing ([Q&A][gpuqa]). Parser fuzzed. `D3DKMTQueryStatistics` rejected: "Reserved for system use" ([doc][d3d]) |

### C.7 Sampling and the "keeps growing" flag

- One sampler thread in `candor-core` calls the `ResourceProbe` trait (in `candor-os`) each interval. The interval is config; its default is set in Phase 1 from the measured self-cost (C.9).
- Per process key, a fixed-capacity ring buffer (window / interval samples), so memory is bounded. Exited processes drop after one window. Long-term history (Phase 2, I) keeps summaries only.
- **Test: Theil-Sen slope** of commit charge over the window: median of pairwise slopes, tolerant of up to about 29.3% corrupted points, much less outlier-sensitive than least squares ([Theil-Sen][ts]). Garbage-collected runtimes (.NET, JavaScript) make sawtooth memory; one spike must not raise the flag, so least squares was rejected.
- Flag only when: (a) the lower bound of the slope interval (percentile of pairwise slopes, same source) is above zero; (b) estimated growth over the window exceeds a minimum size; (c) the window has enough samples. Window, minimum size, sample count and confidence are **config, calibrated by measurement** in Phase 1 on test children (steady grower, sawtooth, flat). No default is claimed from literature.
- Exact computation is O(n^2) ([Theil-Sen][ts]); a small window keeps it cheap.
- Wording: "memory kept growing for N minutes (about X MB/min)"; growth can be a cache.

> For a C# developer: the probe returns `Result<Snapshot, ProbeError>`; a process exiting mid-query is an expected `ProbeError::ProcessGone`, logged and skipped, not an exception. Handles close in `Drop` of a small owner type (the Rust `using`/`IDisposable`), so no path leaks one.

### C.8 Boosters: report and explain, do not build

| Technique | Evidence | Decision |
|---|---|---|
| `EmptyWorkingSet`, `SetProcessWorkingSetSize(-1,-1)` | Both remove "as many pages as possible" from a working set ([EmptyWorkingSet][ews], [SetProcessWorkingSetSize][spwss]). Removed pages stay in RAM as transition pages; touching them again faults, hard if read back from disk ([Working Set][ws]). Commit charge counts committed private memory, so trimming does not lower it (inference from [EX2][ex2]). Russinovich: "at best, RAM optimizers have no effect, and at worst, they seriously degrade performance" ([reprint][hoax]). Raymond Chen on the SoftRAM 95 "memory doubler" ([Old New Thing][softram]). | Not built: breaks rule 1, and `PROCESS_SET_QUOTA` is refused by protected processes ([access rights][par]). The report explains that a smaller number is not a faster PC. |
| Purging standby | Standby is cache reused on demand ([Ask Perf][askperf]); no documented Win32 purge API found (unverified). | Not built; explained. |
| Registry cleaners | "Microsoft does not support the use of registry cleaners"; issues "may not be repairable" ([KB 2563254, archived][kb]). | Excluded (also for B and D). |
| OS memory features | Page combining and compression are managed through MMAgent cmdlets ([Enable-MMAgent][mma]). | Report state later; no change. |

Instead Candor names the groups using the most private memory or still growing, says what each is, suggests close, restart or disable at startup (D, reversible), then measures before and after.

### C.9 The tool's own cost

- Each interval the sampler logs its own CPU time, commit charge, private working set and probe duration; `candor resources --self-cost` reports them.
- Budgets (CPU %, MB) live in the engineering section; this area measures and tests against them. Calibrated in Phase 1, recorded in PROGRESS.md.
- Cheap by design: one reused PDH query; cached handles; `QueryWorkingSetEx` only on demand for one chosen process; no ETW unless opted in.

### C.10 Crates

| Crate | Version | Released | License | Maintenance | Unsafe | Decision |
|---|---|---|---|---|---|---|
| [windows][c-win] | 0.101.0 | 2026-11-30 | MIT OR Apache-2.0 | Microsoft ([repo][wrs]) | FFI; every call `unsafe`; measure with cargo-geiger in Phase 1 | **Chosen** for `candor-os-windows`: "Typed bindings" ([README][wrs]); has feature `Win32_System_Performance` ([Cargo.toml][wrstoml]). Only needed features enabled. |
| [windows-sys][c-wsys] | 0.101.0 | 2026-11-30 | MIT OR Apache-2.0 | Microsoft | Raw FFI; cargo-geiger | "Raw bindings" ([README][wrs]). Not used directly (one binding style); may come transitively. |
| [sysinfo][c-sysinfo] | 0.40.5 | 2026-11-30 | MIT | Active | No `#![forbid(unsafe_code)]` in `lib.rs`; cargo-geiger | **Dev-dependency** cross-check only. On Windows `memory()` = `WorkingSetSize`, `virtual_memory()` = `PrivateUsage`, disk = `GetProcessIoCounters` ([source][sysinfo-src]); no private WS, grouping or GPU. |
| [ntapi][c-ntapi] | 0.4.3 | 2026-02-10 | Apache-2.0 OR MIT | Maintained | Raw native-API FFI | Rejected: undocumented interfaces that may change ([doc][ntqsi]). |
| [ferrisetw][c-ferris] | 1.2.0 | 2024-06-27 | MIT OR Apache-2.0 | README: "still WIP" | "safe Rust abstractions" over ETW; cargo-geiger | Deferred to the elevated network/disk phase; re-check then. Alternative: ETW via `windows`. |
| PDH crate | none | n/a | n/a | None established on crates.io (2026-12-19) | n/a | Use `windows`. |
| [proptest][c-proptest] | 1.12.0 | 2026-10-10 | MIT OR Apache-2.0 | Active | cargo-geiger | Property tests (dev). |

> For a C# developer: no P/Invoke attributes; each Win32 call sits in one small safe function with a `// SAFETY:` comment. `candor-core` depends on the `ResourceProbe` trait, like an injected interface but resolved at compile time through generics, no DI container.

### C.11 Admin rights

| Need | Admin? | Why |
|---|---|---|
| Process list, memory, CPU, I/O counters, connections, GPU, system totals, list sizes | No | Limited-access rights or PDH (cited above); measured non-elevated |
| `QueryWorkingSetEx` on protected processes | Not possible | Needs `PROCESS_QUERY_INFORMATION` ([access rights][par]) |
| Network bytes, true disk I/O | Yes, later, opt-in | ETW rules ([StartTrace][st]); `candor-elevated`, says why first |

Phase 1 needs no elevation.

### C.12 Tests (no user data)

- **Unit** (fake `ResourceProbe`): reconciliation sums exactly and a negative remainder is an error, not clamped; grouping with synthetic tables (PID reuse, parent younger than child, cycle, orphan, svchost with several services, AUMID); CPU % across PID reuse; Theil-Sen on flat, linear, sawtooth and single-spike series.
- **Property** (proptest): each process in exactly one group; group total = sum of members; slope unchanged by a constant offset and scales with data; outliers below the breakdown fraction keep a steady series' slope sign; ring buffer never exceeds capacity.
- **Fuzz**: PDH instance-name parser and counter-path builder.
- **Integration**: `candor-testkit` spawns its own children: one commits and touches a known size (commit and private WS rise by at least that); a CPU burner; a writer of known bytes to a temp file; a 3-level tree; a steady grower and a sawtooth (flag / no flag). Cross-check with sysinfo. Other processes are only read; a counter missing on CI skips with a logged, counted reason.
- **Overhead**: a fixed sampling run fails above budget (C.9).

### C.13 Phase 1 done conditions

`candor resources` (table, JSON) per process and group; `--watch` flags growth; reconciliation sums to the total; tests pass on Windows CI; self-cost within budget; no admin prompt.

#### Sources

Microsoft Learn: [mpi], [ws], [ex2], [gpmi], [qwse], [pi], [ntqsi], [pdhe], [par], [gpt], [gpio], [ioc], [getx], [estats], [st], [ssp], [aumid], [ipij], [pe32], [ews], [spwss], [d3d], [mma], [rammap], [procexp], [vmmap], [resmon], [gpuqa].
Microsoft blogs and support: [gpublog], [askperf], [b10525], [softram], [kb].
Other: [hoax], [chromium], [ts], [si], [wrs], [wrstoml], [sysinfo-src], [c-win], [c-wsys], [c-sysinfo], [c-ntapi], [c-ferris], [c-proptest].
Local non-elevated probes (2026-12-19): `Get-Counter`, `typeperf -qx`, `wevtutil gp`, `Get-Process`.

[mpi]: https://learn.microsoft.com/en-us/windows/win32/memory/memory-performance-information
[ws]: https://learn.microsoft.com/en-us/windows/win32/memory/working-set
[ex2]: https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex2
[gpmi]: https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo
[qwse]: https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-queryworkingsetex
[pi]: https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-performance_information
[ntqsi]: https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation
[pdhe]: https://learn.microsoft.com/en-us/windows/win32/api/pdh/nf-pdh-pdhaddenglishcounterw
[par]: https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights
[gpt]: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes
[gpio]: https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getprocessiocounters
[ioc]: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-io_counters
[getx]: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable
[estats]: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getpertcpconnectionestats
[st]: https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew
[ssp]: https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_status_process
[aumid]: https://learn.microsoft.com/en-us/windows/win32/api/appmodel/nf-appmodel-getapplicationusermodelid
[ipij]: https://learn.microsoft.com/en-us/windows/win32/api/jobapi/nf-jobapi-isprocessinjob
[pe32]: https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/ns-tlhelp32-processentry32w
[ews]: https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-emptyworkingset
[spwss]: https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-setprocessworkingsetsize
[d3d]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/d3dkmthk/nf-d3dkmthk-d3dkmtquerystatistics
[mma]: https://learn.microsoft.com/en-us/powershell/module/mmagent/enable-mmagent
[rammap]: https://learn.microsoft.com/en-us/sysinternals/downloads/rammap
[procexp]: https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer
[vmmap]: https://learn.microsoft.com/en-us/sysinternals/downloads/vmmap
[resmon]: https://learn.microsoft.com/en-us/archive/blogs/yongrhee/how-to-pull-the-information-that-resource-monitor-resmon-exe-provides
[gpuqa]: https://learn.microsoft.com/en-us/answers/questions/5641645/how-to-get-the-special-process-gpu-usage-with-the-pdh-api
[gpublog]: https://devblogs.microsoft.com/directx/gpus-in-the-task-manager/
[askperf]: https://techcommunity.microsoft.com/blog/askperf/where-has-all-my-physical-ram-gone/375315
[b10525]: https://blogs.windows.com/windowsexperience/2015/08/18/announcing-windows-10-insider-preview-build-10525/
[softram]: https://devblogs.microsoft.com/oldnewthing/20211111-00/?p=105897
[kb]: https://web.archive.org/web/2023id_/https://support.microsoft.com/en-us/help/2563254/microsoft-support-policy-for-the-use-of-registry-cleaning-utilities
[hoax]: https://www.tweakhound.com/BadTweaks_pdfback/The%20Memory-Optimization%20Hoax%20_%20IT%20Pro.pdf
[chromium]: https://www.chromium.org/developers/design-documents/multi-process-architecture/
[ts]: https://en.wikipedia.org/wiki/Theil%E2%80%93Sen_estimator
[si]: https://github.com/winsiderss/systeminformer
[wrs]: https://github.com/microsoft/windows-rs
[wrstoml]: https://raw.githubusercontent.com/microsoft/windows-rs/master/crates/libs/windows/Cargo.toml
[sysinfo-src]: https://github.com/GuillaumeGomez/sysinfo/blob/master/src/windows/process.rs
[c-win]: https://crates.io/crates/windows
[c-wsys]: https://crates.io/crates/windows-sys
[c-sysinfo]: https://crates.io/crates/sysinfo
[c-ntapi]: https://crates.io/crates/ntapi
[c-ferris]: https://crates.io/crates/ferrisetw
[c-proptest]: https://crates.io/crates/proptest

## D. Startup and background load

**Feasibility: Partial.** Listing startup entries, tasks and services with their publisher is reliable. Limits: the format Task Manager uses to mark an entry disabled is undocumented (community-researched, D.3), and Task Manager's impact data source is not public; Candor measures boot time from the event log, which needs admin (probed 2026-12-19: denied to a standard user; see "Admin needs (D, E, F)").

### D.1 What is reported and where it comes from

| Source | OS interface | Read as standard user? | Change mechanism | Admin to change? |
|---|---|---|---|---|
| Run / RunOnce (HKCU, HKLM) | Registry, [four documented keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys); command ≤ 260 chars; run order not fixed; Windows may delay them. | Yes | `StartupApproved\Run` value, as Task Manager (D.3) | HKCU: no. HKLM: where its approval value lives is (unverified); check on test VM. |
| Startup folders (user, all users) | Folder listing plus `.lnk` target resolution | Yes | `StartupApproved\StartupFolder` (both subkeys exist under HKCU here) | Same as above |
| Scheduled tasks | Task Scheduler 2.0 COM (`ITaskService`, `ITaskFolder`, `IRegisteredTask`). [`IRegisteredTask::put_Enabled`](https://learn.microsoft.com/en-us/windows/win32/api/taskschd/nf-taskschd-iregisteredtask-put_enabled) takes a VARIANT_BOOL (-1 true, 0 false). | Readable ones (unverified which are hidden; measure in Phase 3) | `put_Enabled` | Own tasks: no (unverified). System tasks: yes. |
| Services | SCM: `EnumServicesStatusEx`, `QueryServiceConfig`, [`ChangeServiceConfig`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw) (start types auto 0x2, demand 0x3, disabled 0x4). Delayed start goes through `ChangeServiceConfig2`. | Yes (default rights include enumerate and `SERVICE_QUERY_CONFIG`). Services refusing `SERVICE_QUERY_STATUS` are [silently omitted](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights); Candor says "list may be incomplete". | `ChangeServiceConfig` | Yes ([`SERVICE_CHANGE_CONFIG`: Administrators only](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)) |
| Browser extensions | Chrome/Edge: profile `Preferences` + `Secure Preferences` JSON (present here). Firefox: `extensions.json` (unverified; Firefox not installed here). | Yes (read-only) | **None**; Candor tells the user how to open the browser's extensions page | n/a |
| Publisher | [`WinVerifyTrust`](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) with `WINTRUST_ACTION_GENERIC_VERIFY_V2`. Catalog-signed files: CryptCATAdmin functions. Signer name: `CryptQueryObject` + certificate name functions (unverified call chain; Phase 3). | Yes | n/a | No |
| Boot impact | `Microsoft-Windows-Diagnostics-Performance/Operational`: [event 100](https://eventlogxp.com/blog/windows-boot-performance-diagnostics-1/) = boot, BootTime = MainPathBootTime + BootPostBootTime (ms); 101/102/103/109 = app/driver/service/device that slowed startup. | **No** ("unauthorized operation" as standard user, probed) | n/a | Yes, to read |

**Why extensions are read-only.** Chromium browsers protect `Secure Preferences` with an HMAC so only the browser changes it; [Picazo-Sanchez et al.](https://research.chalmers.se/en/publication/521711) showed bypassing it enables hijacking and silent extension changes. Candor will not use that technique. An edit without the MAC would be detected or undone (unverified for current versions). The browser's own UI is the supported path.

**Startup impact.** Microsoft defines Task Manager's levels as: [High above 1 s CPU or 3 MB disk I/O, Medium 300–1000 ms or 300 KB–3 MB, Low below both](https://learn.microsoft.com/en-us/archive/blogs/tip_of_the_day/tip-of-the-day-startup-itemsagain). New items stay "not measured" until the next reboot. Microsoft does not document where Task Manager reads these numbers, so Candor does not claim to reproduce them. Candor (1) reads boot-time history (event 100) and slow items (101–103) through the elevated helper, (2) after a change compares BootTime over the next boots and reports the measured difference or "no measurable change", (3) points to [Windows Performance Recorder](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/windows-performance-recorder). WPR is part of the Windows ADK and is not bundled.

### D.2 Existing tools
- **Task Manager, Startup apps tab.** Enable or disable entries, with an impact rating ([definition](https://learn.microsoft.com/en-us/archive/blogs/tip_of_the_day/tip-of-the-day-startup-itemsagain)).
- **[Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns).** Widest autostart coverage; uncheck to disable; signature check; hide Microsoft entries; `autorunsc` CSV/XML. Candor follows it: show all, mark signed Microsoft entries, disable rather than delete.

### D.3 Disable format (StartupApproved)
No Microsoft specification found. A [forensics write-up](https://windowsir.blogspot.com/2022/07/does-autostart-really-mean-autostart.html) reports 12 bytes: first DWORD 0x02 or 0x06 = enabled; 0x03 = disabled, last 8 bytes a FILETIME of the disable time; re-enabling writes 0x02 and zeroes the rest. Any other value = **Unknown state**, and Candor refuses to change it. Phase 3 must confirm on Windows 10 and 11 VMs that Task Manager shows what Candor wrote; otherwise these entries become report-only.

### D.4 Safety design
- **Risk levels.** User-scope third-party entries: **Review**. Machine-scope entries, services and tasks under `\Microsoft\`: **Advanced**. Changed only through the OS mechanisms above; never deleted (disabling is enough and reversible).
- **Rule 4 for Advanced entries.** Advanced services change only through the documented service API and Advanced tasks only through `IRegisteredTask::put_Enabled`. Machine-scope Run and Startup-folder entries are Advanced, but their only disable mechanism is the undocumented StartupApproved value (D.3), which is not an interface the OS provides. So Candor never writes it for them: it reports them and opens Settings > Apps > Startup (`ms-settings:startupapps`, [Settings URIs](https://learn.microsoft.com/windows/apps/develop/launch/launch-settings-app)) for the user to toggle there. Writing StartupApproved stays limited to Review (user-scope) entries, with the D.3 checks.
- **History before change.** Stored first: entry id, location, exact previous raw value (bytes, start type + delayed flag, or Enabled), new value, time, tool version. Undo checks the current value still equals what Candor wrote; on drift it reports and does not overwrite.
- **Dry run.** A dry run lists every change with its previous and new value. Nothing is written.
- **No network.** WinVerifyTrust revocation is set to avoid network fetches (rule 9; exact `WINTRUST_DATA` flags unverified, Phase 3); results say "revocation not checked".

> **For a C# developer:** COM objects from the `windows` crate are smart pointers. `Release` runs in `Drop` when the value goes out of scope, so there is no `Marshal.ReleaseComObject`. A failed HRESULT comes back as `Err(windows::core::Error)`, not as a thrown `COMException`. Candor maps it into a typed `StartupError` with the context (task path, HRESULT).

## E. Installed software

**Feasibility: Partial.** Program list, install date and own uninstaller: reliable. Size: self-reported. Last use: weak evidence. Leftovers: heuristic.

### E.1 Sources

| Data | Interface | Notes |
|---|---|---|
| Win32 programs | Registry `...\CurrentVersion\Uninstall` subkeys | [HKLM\…\Uninstall](https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key): DisplayName, Publisher, DisplayVersion, InstallLocation, EstimatedSize, UninstallString. For MSI, **InstallDate = last servicing time**, not first install. EstimatedSize units not stated (unverified: KB). Also read: `WOW6432Node`, HKCU, `QuietUninstallString`, `SystemComponent` (unverified conventions; test VM). |
| MSI products | [`MsiEnumProducts`](https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msienumproductsw) | Per-user, per-machine and advertised products; cross-check and product code. |
| AppX/MSIX | [`PackageManager.FindPackagesForUser("")`](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.findpackagesforuser) | Current user without admin. **Another user's SID needs admin.** |
| Cross-check | [`winget list`](https://learn.microsoft.com/en-us/windows/package-manager/winget/list) | Apps installed by any means; optional, never required. |

**Size.** Two labeled numbers: "reported by installer" (EstimatedSize) and "measured" (area A scanner on InstallLocation, when present).

**Last use (honest view).**

| Evidence | Standard user (probed here 2026-12-19) | Reliability |
|---|---|---|
| UserAssist (HKCU, ROT13 value names) | Readable (9 GUID subkeys) | Weak: entries without execution on Windows 10+; command-line launches not counted ([Cyber Triage](https://www.cybertriage.com/?p=27721)). |
| Prefetch folder | Access denied | Admin; no Microsoft format documentation found (unverified); later phase |
| BAM registry key | Access denied | Admin; no Microsoft format documentation found (unverified); later phase |
| Amcache.hve | Access denied | Admin; undocumented; not planned |
| Timeline | n/a | [Retired in Windows 11](https://support.microsoft.com/en-us/windows/ai/ai-features/get-help-with-timeline) |

Candor shows "Last seen used (approximate, UserAssist)" or **"Unknown"**, and never recommends an uninstall on last use alone.

**Leftovers (heuristic).** Folders under Program Files (both), ProgramData (quarantining these needs admin, so it runs in `candor-elevated`; see "Admin needs (D, E, F)"; they are an exception to the protected-path policy only for a folder the user confirmed and no installed product claims), %APPDATA%, %LOCALAPPDATA% matching no installed product's name, publisher or InstallLocation, and holding no running image. **Review** only, never pre-selected, removed via area B quarantine. Registry leftovers: report only (rule 10, no "registry fixing").

**Uninstall.** Only the program's own `UninstallString`, parsed without a shell and started as a process; MSI: `msiexec /x {ProductCode}` (switches unverified, Phase 3); AppX: open Settings > Apps. The uninstaller elevates itself; Candor does not. History records entry list, folder sizes and free space before and after, then the leftover scan is offered.

### E.2 Existing tools
- **Windows Settings > Installed apps.** The built-in list that starts each program's uninstaller (unverified; no source opened).
- **[Bulk Crap Uninstaller](https://github.com/Klocman/Bulk-Crap-Uninstaller).** Apache 2.0 (README). An open-source bulk uninstaller. Its leftover detection is the likely precedent for Candor's heuristic (unverified: only the README license line was read).
- **Revo Uninstaller** and **Geek Uninstaller.** Commercial or freeware uninstallers with leftover scans (unverified: vendor pages not opened).

> **For a C# developer:** a registry value can be missing, so the program record uses `Option<String>`, not `null`. The compiler forces every missing field to be handled where it is read.

## F. Disk health and maintenance

**Feasibility: Partial.** Drive type and NVMe health are reliable where the driver answers. ATA SMART needs a read/write device handle ([`IOCTL_ATA_PASS_THROUGH`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_ata_pass_through); in practice admin, probed in F.1). USB devices may answer nothing; in the probe one NVMe drive also refused the health query.

### F.1 Interfaces and probe results (standard user, this machine, 2026-12-19)

| Need | Interface | Result here |
|---|---|---|
| SSD vs HDD | `IOCTL_STORAGE_QUERY_PROPERTY` + `StorageDeviceSeekPenaltyProperty` ([`IncursSeekPenalty`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ns-ntddstor-_device_seek_penalty_descriptor)) | Works with a zero-access handle on both NVMe drives. Fails (ERROR_INVALID_FUNCTION) on the USB stick. |
| TRIM support | Same IOCTL, `StorageDeviceTrimProperty` | Works on both NVMe drives. Fails on USB. |
| Drive type (second source) | CIM `MSFT_PhysicalDisk` (MediaType, BusType, HealthStatus) | Readable. MediaType is SSD for the NVMe drives and "Unspecified" for USB. |
| NVMe health log | Same IOCTL, `StorageDeviceProtocolSpecificProperty`, `NVMeDataTypeLogPage`, `NVME_LOG_PAGE_HEALTH_INFO` ([Microsoft guide](https://learn.microsoft.com/en-us/windows/win32/fileio/working-with-nvme-devices)). For adapter-level log-page requests, `ProtocolDataLength` must be at least 512 bytes. | Micron NVMe: returned the log (temperature, percentage used). KIOXIA NVMe: ERROR_INVALID_FUNCTION. The adapter-property form is (unverified); try it in Phase 3. |
| NVMe temperature | `StorageDeviceTemperatureProperty` ([same guide](https://learn.microsoft.com/en-us/windows/win32/fileio/working-with-nvme-devices)) | Not probed |
| ATA SMART | [`IOCTL_ATA_PASS_THROUGH`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_ata_pass_through): "no administrative privileges" needed, but the handle needs **read/write** access. `SMART_RCV_DRIVE_DATA` docs not found (unverified). | Opening `\\.\PhysicalDrive0` read/write as a standard user: **ERROR_ACCESS_DENIED**. So in practice, admin. |
| Reliability counters | [`Get-StorageReliabilityCounter`](https://learn.microsoft.com/en-us/powershell/module/storage/get-storagereliabilitycounter) / `MSFT_StorageReliabilityCounter` (temperature, wear, read/write errors, power-on hours) | "Access to CIM resource not available" as a standard user. Admin needed. |
| Battery health | [`IOCTL_BATTERY_QUERY_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/power/ioctl-battery-query-information) returning [`BATTERY_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/power/battery-information-str) (designed and full-charge capacity); behind the `PowerSource` trait | Not probed (unverified); "no battery" is a valid result |
| TRIM enabled in Windows | `fsutil behavior query DisableDeleteNotify` | Readable. **On this machine NTFS shows DisableDeleteNotify = 1, so Windows does not send TRIM.** |
| Free space | Volume free/total from area A, sampled into history | n/a |

**Policy.** Query IOCTLs only; never `IOCTL_STORAGE_PROTOCOL_COMMAND`, Set Features or firmware IOCTLs. No answer → "health not available through this connection" plus the error code. NVMe: raw fields (critical warning, available spare, percentage used, media errors, temperature) explained; no invented "health %". Windows itself [monitors only NVMe SSDs](https://support.microsoft.com/en-us/help/4564625/what-to-do-about-a-critical-warning-for-a-storage-device) and shows estimated remaining life, available spare and temperature.

**Free-space trend.** Each scan and scheduled report stores (volume id, time, free, total) in history. "Days until full" appears only with enough samples and a good fit (thresholds are design parameters set in Phase 3); otherwise the series only.

### F.2 Maintenance by drive type (Advanced, only the OS's own tools)
- **[`Optimize-Volume`](https://learn.microsoft.com/en-us/powershell/module/storage/optimize-volume) defaults.** HDD: analyze plus defragment. SSD with TRIM: ReTrim. SSD without TRIM, removable FAT, or unknown: no operation. It runs at low priority by default and supports `-WhatIf`. Candor recommends exactly this default. It never starts a manual defragmentation of an SSD, and Candor has no defragmenter of its own. The run goes through the elevated helper, which calls the cmdlet or `defrag.exe` (unverified: `defrag.exe` switches, confirm in Phase 3).
- **[`chkdsk`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk)** needs Administrators group membership. `/scan` is an online NTFS scan. `/f` needs the volume locked. If it cannot be locked (for example the system volume), chkdsk offers to run at the next restart. Candor offers `/scan` through the helper when there are signals (dirty bit, NVMe media errors, event-log disk errors). Candor never runs `/f` or `/r` itself. It shows the command and explains the reboot.
- **TRIM disabled** (as on this machine). Candor reports it and explains it. It does not change it automatically; this is a question for the user.

### F.3 Existing tools
- **Windows Settings > Disks & volumes.** NVMe health only ([support page](https://support.microsoft.com/en-us/help/4564625/what-to-do-about-a-critical-warning-for-a-storage-device)).
- **[CrystalDiskInfo](https://github.com/hiyohiyo/CrystalDiskInfo).** MIT license. A SMART viewer (feature list unverified: only the license file was opened).
- **[smartmontools](https://sourceforge.net/projects/smartmontools/)** (`smartctl`). **GPLv2**, runs on Windows. Candor will **not bundle** it. The user may point Candor at an installed copy later.
- **HD Sentinel.** Commercial (unverified: vendor page not opened).

## Crates for D, E and F

| Crate | Version checked | Released | License | Maintenance | Unsafe | Decision |
|---|---|---|---|---|---|---|
| [windows](https://crates.io/crates/windows) | 0.101.0 | 2026-11-30 | MIT OR Apache-2.0 | Microsoft, about 474 M downloads | FFI bindings, so calls are `unsafe`. Its lib.rs has no `forbid(unsafe_code)`. Measure with cargo-geiger in Phase 1. | **Chosen.** One binding for everything here. These features exist in its [Cargo.toml](https://github.com/microsoft/windows-rs): `Win32_System_Registry`, `_Services`, `_TaskScheduler`, `_EventLog`, `_Ioctl`, `_ApplicationInstallationAndServicing`, `_Power`, `_Restore`, `_Wmi`, `Win32_Security_WinTrust`, `Win32_Security_Cryptography_Catalog`, `Management_Deployment`. |
| [windows-registry](https://crates.io/crates/windows-registry) | 0.101.0 | 2026-11-30 | MIT OR Apache-2.0 | Same repository | Safe wrapper. lib.rs has no `forbid`. cargo-geiger in Phase 1. | **Chosen** for registry reads and writes. |
| [winreg](https://crates.io/crates/winreg) | 0.56.0 | 2026-03-14 | MIT | Active | No `forbid` found | Rejected. It duplicates windows-registry. |
| [windows-service](https://crates.io/crates/windows-service) | 0.8.1 | 2026-05-08 | MIT OR Apache-2.0 | Mullvad | No `forbid` | Rejected for now. It mainly helps to *implement* services. Direct SCM calls are few. |
| [wmi](https://crates.io/crates/wmi) | 0.18.4 | 2026-03-27 | MIT OR Apache-2.0 | Active | lib.rs allows `unused_unsafe` | Rejected. Its [Cargo.toml](https://github.com/ohadravid/wmi-rs) pins `windows >=0.59,<0.63`, which would add a second, older copy of `windows`. Direct IOCTLs cover drive type and NVMe health. A few CIM reads can use `Win32_System_Wmi` directly. |
| [serde_json](https://crates.io/crates/serde_json) | 1.0.157 | 2026-12-07 | MIT OR Apache-2.0 | Very active | No `forbid` in lib.rs. cargo-geiger in Phase 1. | **Chosen** to read browser JSON (read-only). |

Pure parsers (StartupApproved, NVMe health log, ATA SMART table, UserAssist, `UninstallString`, battery structures) are OS-neutral functions over byte slices in `candor-fs-parsers`, fuzzed there. That crate's scope is "pure parsers of OS byte formats, no OS calls", so it also holds these registry and IOCTL formats; `candor-os` keeps only traits and types.

## Admin needs (D, E, F)
| Operation | Why |
|---|---|
| Read the Diagnostics-Performance log | Denied to a standard user (probed) |
| Change service start type | `SERVICE_CHANGE_CONFIG` is granted only to Administrators ([cited](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)) |
| Disable system scheduled tasks, HKLM Run entries | Machine-wide objects (unverified per object; the helper is requested only on ERROR_ACCESS_DENIED) |
| ATA SMART, reliability counters | Read/write device handle, or CIM access, denied (probed) |
| chkdsk /scan, Optimize-Volume | [chkdsk requires Administrators](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk). Optimize-Volume is the same (unverified). |
| Prefetch / BAM (later phase) | Access denied (probed) |
| Quarantine leftovers under Program Files or ProgramData (E) | Those folders are writable only by Administrators (unverified per folder; the helper is requested only on ERROR_ACCESS_DENIED) |
| Battery health | Not needed (unverified; Phase 3 probes `IOCTL_BATTERY_QUERY_INFORMATION` as a standard user) |
| BitLocker status, restore point | `manage-bde -status` and `Checkpoint-Computer`: admin need unverified ("Features you did not list"); Phase 3 probes both |
| AppX for other users | [Documented](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.findpackagesforuser) |

All of these go through `candor-elevated`, one operation at a time. The prompt states the reason.

## Tests (D, E, F)
- **Unit.** StartupApproved decode/encode on fixtures (0x02, 0x06, 0x03+FILETIME, unknown → refuse); `UninstallString`/msiexec parsing; ROT13; NVMe health-log fields from fixture buffers; trend fit; risk assignment.
- **Property-based.** StartupApproved round trip. The leftover heuristic never yields Safe and never pre-selects. Undo of any recorded change restores the exact previous bytes. Drift is detected when the current value differs.
- **Fuzz.** StartupApproved, NVMe health log, ATA SMART table, UserAssist values, and the extraction from browser JSON.
- **Fakes.** `candor-testkit` fakes of `StartupStore`, `ServiceStore`, `TaskStore`, `InstalledSoftware`, `DriveHealthSource`, `PowerSource` (names as in "OS abstraction"); the disable → history → undo flow runs against them.
- **Real-OS integration (Windows CI).** Writes only to `HKCU\Software\CandorTest\…` and to tasks in a `\CandorTest\` folder, deleted afterwards. Disk queries are read-only; "not supported" is a valid result. Leftover tests use temp trees with injected roots. No real user data is read.
- **Manual VM check, recorded in PROGRESS.md.** Task Manager shows the state Candor wrote, on Windows 10 and Windows 11.

#### Sources
- https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys
- https://learn.microsoft.com/en-us/windows/win32/api/taskschd/nf-taskschd-iregisteredtask-put_enabled
- https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights
- https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw
- https://windowsir.blogspot.com/2022/07/does-autostart-really-mean-autostart.html
- https://learn.microsoft.com/en-us/archive/blogs/tip_of_the_day/tip-of-the-day-startup-itemsagain
- https://eventlogxp.com/blog/windows-boot-performance-diagnostics-1/
- https://learn.microsoft.com/en-us/windows-hardware/test/wpt/windows-performance-recorder
- https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust
- https://research.chalmers.se/en/publication/521711
- https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key
- https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msienumproductsw
- https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.findpackagesforuser
- https://learn.microsoft.com/en-us/windows/package-manager/winget/list
- https://www.cybertriage.com/?p=27721
- https://support.microsoft.com/en-us/windows/ai/ai-features/get-help-with-timeline
- https://github.com/Klocman/Bulk-Crap-Uninstaller
- https://learn.microsoft.com/en-us/windows/win32/fileio/working-with-nvme-devices
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ns-ntddstor-_device_seek_penalty_descriptor
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_ata_pass_through
- https://learn.microsoft.com/en-us/powershell/module/storage/get-storagereliabilitycounter
- https://learn.microsoft.com/en-us/powershell/module/storage/optimize-volume
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk
- https://support.microsoft.com/en-us/help/4564625/what-to-do-about-a-critical-warning-for-a-storage-device
- https://github.com/hiyohiyo/CrystalDiskInfo
- https://sourceforge.net/projects/smartmontools/
- crates.io pages of windows, windows-registry, winreg, windows-service, wmi, serde_json; https://github.com/microsoft/windows-rs; https://github.com/ohadravid/wmi-rs
- Local read-only probes, standard user, 2026-12-19 (event log, CIM, fsutil, IOCTLs, disk open, Prefetch/BAM/Amcache/UserAssist, browser file names).

## H. File recovery

**Undo** (H.1) and **Recovery** (H.2) have separate code, CLI verbs and GUI pages and share no state.

### H.1 Undo

**Feasibility: Partial** (aligned with "Quarantine, Recycle Bin and undo"). Content, times, attributes, streams and DACL come back exactly, because Candor wrote the copy and the manifest; a foreign owner or the SACL needs privileges, and hard links are handled only partly. Design: "## Quarantine, Recycle Bin and undo". Separation rules:

- The CLI has `candor undo list|show|restore <operation-id>` and `candor recover ...`. No command mixes the two.
- GUI: an Undo page in History; a separate "Recover deleted files" page opening on the limits panel (H.2.6). Undo never reads raw disks; Recovery never reads the quarantine.

### H.2 Recovery of files deleted by other means

**Overall feasibility: Partial.** Candor can only recover what the OS and the disk kept.

| Source | Verdict | Main limit |
|---|---|---|
| 1. Recycle Bin | Reliable | Only if deleted to the bin and not emptied (Shift+Delete skips it: unverified here; scenario S7 in the recovery tests confirms it). |
| 2. Shadow copies and backups | Partial | A copy from before the deletion must exist. Listing shadow copies needs admin. |
| 3. NTFS deleted MFT records | Partial | Record and clusters must not be reused yet. |
| 3. exFAT and FAT32 deleted entries | Partial | exFAT good when contiguous (NoFatChain); FAT32 loses the chain, so contiguous files only. |
| 4. Deep scan (carving) | Partial | No names or paths; fragmented files damaged or lost. |
| ReFS | Not reliably possible | We found no public on-disk spec for ReFS (absence unverified). Microsoft's winfr page describes support for NTFS, FAT and exFAT ([winfr][h-winfr]). |
| SSD after TRIM | Not reliably possible | On drives that return deterministic zeroes after TRIM, recovery is "impossible via normal reads" ([Elcomsoft][h-trim]). |

#### Existing tools (references only; nothing is bundled)

| Tool | What it does |
|---|---|
| Windows File Recovery (`winfr`) | Store CLI with regular and extensive modes, plus legacy `/ntfs` (MFT), `/segment` (file record segments) and `/signature` (file headers) modes. FAT and exFAT work only in extensive or signature mode. "The source and destination drives must be different." ([winfr][h-winfr]) |
| PhotoRec and TestDisk (GPL v2+) | PhotoRec carves by signature, block by block, with read-only access to the source. TestDisk checks partition and boot sectors and recovers lost partitions. ([PhotoRec][h-photorec], [TestDisk][h-testdisk]) |
| Recuva, R-Studio, DMDE | Undelete tools; references only ([Recuva][h-recuva], [R-Studio][h-rstudio], [DMDE][h-dmde]). |
| `mft_dump` | Dumps `$MFT`, `$UsnJrnl`, `$I30` and `$LogFile`, deleted records included ([mft][h-mft]). |
| Explorer "Restore previous versions" and File History | The built-in way to restore earlier versions of a file ([File History][h-fh]). |

#### H.2.1 Recycle Bin

- **Layout.** Each volume has `X:\$Recycle.Bin\<SID>\`. Every deleted item becomes a pair: `$I` holds the metadata and `$R` holds the data. Both names end in "the same 6 random characters and the original extension" ([Champlain][h-champ]). A `$I` with no `$R` is reported as an orphan.
- **`$I` format.** All fields are little-endian ([libyal][h-libyal]):

| Offset | v1 (introduced in Vista) | v2 (introduced in Windows 10) |
|---|---|---|
| 0 | u64 version = 1 | u64 version = 2 |
| 8 | u64 original size | u64 original size |
| 16 | FILETIME deletion time (UTC) | FILETIME deletion time (UTC) |
| 24 | UTF-16LE path, null-terminated | u32 path length in characters |
| 28 | n/a | UTF-16LE path, null-terminated |

- **Parser** (`candor-fs-parsers::recycle`, fuzzed). It rejects unknown versions and lengths that run past the buffer. Invalid UTF-16 is kept as raw code units.
- **Enumeration.** The user's own SID folder needs no admin. Other users' folders are expected to be ACL-protected (unverified; Phase 4 checks) and are reported as "needs admin", not skipped.
- **Restore, two ways:**
  1. **Through the shell, to the original location.** Bind to the Recycle Bin, get `IContextMenu` with `GetUIObjectOf`, and call `InvokeCommand` with the verb `"undelete"`. To restore elsewhere, use `IDataObject` and the target folder's `IDropTarget`. The bin ignores `CMIC_MASK_FLAG_NO_UI`, so conflict dialogs can still appear ([Old New Thing][h-ont]). Items are matched by original path and deletion time.
  2. **Copy `$R` to another drive** (default; the bin is untouched).

#### H.2.2 Shadow copies and backups

- **Volume Shadow Copy (admin).** The elevated helper calls `IVssBackupComponents`: `InitializeForBackup`, then `SetContext`, then `Query(VSS_OBJECT_SNAPSHOT)`.
  - `Query` fails with `E_ACCESSDENIED` when "the caller is not an administrator or a backup operator" ([Query][h-vssq]). Requesters need Administrators, Backup Operators or LocalSystem ([VSS security][h-vsssec]).
  - Files are read at `m_pwszSnapshotDeviceObject` + the volume-relative path ([VSS_SNAPSHOT_PROP][h-vssprop]). We expect that device name to look like `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN` (unverified; compare with `vssadmin list shadows` ([doc][h-vssadmin]) in Phase 4).
  - `Win32_ShadowCopy` is not the main path: its page says "Minimum supported client: None supported" ([class][h-wmisc]).
  - Candor never creates, deletes or resizes shadow copies. Creating one writes to the source volume.
- **Previous Versions and File History.** Candor points the user to Explorer's "Restore previous versions" and "Restore to...". File History copies libraries and the Desktop to an external drive or network location ([File History][h-fh]). Its folder layout is not parsed (no official doc found).
- **Windows Backup app.** Mentioned only. It backs up folders, settings and apps "to the cloud", and only for Microsoft-account users ([KB5032038][h-kbbackup]).
- **OneDrive recycle bin.** Mentioned with a link only. Personal accounts keep items for 30 days, work or school accounts for 93 days unless an admin changed this ([OneDrive][h-od]). Candor never uploads or downloads anything (spec rule 9).

#### H.2.3 Deleted entries in file-system metadata

**NTFS** (structures per [linux-ntfs][h-ntfsrec]):

1. Read `$Boot`, then walk every FILE record of `$MFT`: apply the fixups and check the signature. A record whose flag 0x01 "Record is in use" is clear is a candidate.
2. `$FILE_NAME` (0x30) gives the name and the "File reference to the parent directory" ([file_name][h-ntfsfn]). The path is rebuilt by walking parents and checking each sequence number. If a parent was reused, the file becomes `[Orphaned]\name`, as `mft_dump` shows it ([mft][h-mft]).
3. `$STANDARD_INFORMATION` (0x10) holds C/A/M/R times ([SI][h-ntfssi]). Candor shows these times next to the `$FILE_NAME` times.
4. `$DATA`:
   - Resident: the bytes sit inside the record ([attribute header][h-ntfsah]). That is "about 700 bytes in the usual 1024-byte record" ([mft][h-mft]).
   - Non-resident: decode the runlist ([data runs][h-ntfsdr]). Sparse runs read as zeroes. Compressed or encrypted streams are reported as not recoverable, with the reason.
5. Each cluster is checked against `$Bitmap`, where one bit is one LCN ([bitmap][h-ntfsbm]), and against an index of the clusters that live records claim.
6. Supporting evidence: `$UsnJrnl:$J` (each change with the file name, per [change journals][h-usn]), `$LogFile`, and `$I30` slack ([mft][h-mft]). These give names and deletion times even after a record was reused.

**exFAT** ([spec][h-exfat]):

- An entry whose `EntryType` bit 7 (InUse) is 0 is unused, which makes it a candidate. 0x00 marks the end of the directory ([spec][h-exfat] 6.2.1).
- The set is rebuilt from a File entry (7.4: attributes and Create/LastModified/LastAccessed timestamps), a Stream Extension entry (7.6: FirstCluster, DataLength, ValidDataLength) and File Name entries (7.7).
- `SetChecksum` (6.3.3) covers the entry bytes. Deletion changes the InUse bits, so a mismatch is expected. The checksum is used only as a confidence signal, and Phase 4 measures it on Windows-made images.
- `NoFatChain` = 1 means one contiguous run (6.4.2.2), which recovers well. Otherwise the chain was in the FAT, so the file is recovered "assumed contiguous".
- Allocation Bitmap bit 0 means the cluster is free (7.1.5).

**FAT32:**

- A deleted file's first name character becomes 0xE5 ([SANS][h-sans]).
- A 2012 practitioner thread reports that Microsoft's driver also clears the high word of the first cluster and the FAT chain, and a recovery-tool author there tries possible high values and picks one by signature ([Forensic Focus][h-ffhw]). Not a Microsoft source: unverified, and Phase 4 measures it.
- Candor does the same: when the high word is 0 it tries each high word whose cluster is free and chooses by content signature.
- Only contiguous recovery is possible: ceil(size / cluster) clusters from the first cluster. Long-file-name entries are linked by their checksum.

#### H.2.4 Deep scan (carving)

Candor reads free clusters (or the whole image in "full" mode) and looks for headers at cluster starts, as PhotoRec does ([PhotoRec][h-photorec]). Each hit is then validated against its format's structure. Signatures and validators are code in `candor-fs-parsers::carve`, not rule files.

| Format | Start / end | Structure check |
|---|---|---|
| JPEG | FF D8 FF E0/E1/FE ([PhotoRec][h-photorec]) / FF D9 | Marker segment lengths chain to SOS, then EOI (ITU-T T.81; not opened, verify in Phase 4) |
| PNG | Signature (5.2) / IEND (11.2.4) | Every chunk's length and CRC-32 (5.3, 5.5) ([PNG][h-png]) |
| ZIP / OOXML | 0x04034b50 / 0x06054b50 | Central directory entries (0x02014b50) point at local headers; each member's CRC-32 ([APPNOTE][h-zip]) |
| PDF | `%PDF-` / `%%EOF` | xref offsets land on `obj` (ISO 32000; unverified) |
| MP4 / MOV | `ftyp` box | Box sizes tile the file and `moov` exists (ISO/IEC 14496-12; unverified) |

PhotoRec's output is exact only "If the data is not fragmented" ([PhotoRec][h-photorec]). A fragmented file is truncated at the first cluster that belongs to something else, and its validation failure is reported with the offset. Carved files have no name, path or dates.

#### H.2.5 Raw access, disk images and the write barrier

- **Open.** `CreateFileW` on `\\.\X:` or `\\.\PhysicalDriveN` with `GENERIC_READ`, `FILE_SHARE_READ|FILE_SHARE_WRITE` and `OPEN_EXISTING`. The caller "must have administrative privileges", and a volume open must include `FILE_SHARE_WRITE` ([CreateFileW][h-cf]).
- **Alignment.** Per "assume all Microsoft file systems open volume handles as noncached", offsets, lengths and buffers are sector-aligned; sector size from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` ([geometry][h-geom]). Reading the last sectors needs `FSCTL_ALLOW_EXTENDED_DASD_IO` ([CreateFileW][h-cf]).
- **Never write.** `BlockSource` (candor-os) has read methods only; a CI grep checks that the raw module never requests `GENERIC_WRITE`.
- **Destination on a different drive.** Candor resolves the source and the destination with `GetVolumePathNameW` ([doc][h-gvpn]) and `GetVolumeNameForVolumeMountPointW` ([doc][h-gvn]) and compares the volume GUIDs. It also compares disk numbers from `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` ([CreateFileW][h-cf]), so a different partition on the same disk is refused.
- **Image mode.** A raw `.img` or `.dd` file is a normal file and needs no admin. For VHD and VHDX there is no mature parser crate (see the crate table). Candor attaches them with `AttachVirtualDisk` and `ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY | ..._NO_DRIVE_LETTER`, which needs `SE_MANAGE_VOLUME_PRIVILEGE` ([attach][h-avd], [flags][h-avdf]).
- **Image first.** `candor recover image --source X: --to E:\x.img` copies sectors and writes a SHA-256 sidecar; recommended for a live system volume, which the OS keeps writing.
- **BitLocker.** A raw image of an encrypted volume holds ciphertext. Reading the unlocked volume through `\\.\X:` is expected to give plaintext (unverified; Phase 4 tests it on a BitLocker test VHDX).

**Elevation.** The parsers handle untrusted bytes, so they run **unelevated**. candor-elevated opens one device read-only and only answers "read N aligned bytes at offset" over the per-user pipe from "### Elevation". A parser bug triggered by a crafted disk therefore never runs as admin. IPC cost is cut with large aligned reads and measured in Phase 4.

> **For a C# developer:** `BlockSource` is a trait (like an interface) with no DI container: the scanner is generic over it, so tests pass an in-memory image. Parsers take `&[u8]` and return `Result<_, ParseError>` instead of throwing; a truncated record is an error value, not an exception. A lost name is `Option::None`, never null. The raw handle closes in `Drop`, like `using` that cannot be forgotten.

#### H.2.6 Limits stated before every scan

Shown in the CLI and in a GUI panel that cannot be skipped, filled in for the chosen source:

- **TRIM.** NTFS TRIM is "enabled by default". `fsutil behavior query DisableDeleteNotify` shows it ([fsutil][h-fsutil]). Whether that query needs admin is unverified. After TRIM, DZAT drives read zeroes and DRAT drives usually do ([Elcomsoft][h-trim]). All-zero candidates are flagged "likely trimmed", and the drive type comes from area F.
- **Overwritten space.** Recovery fails when "the free space was overwritten, especially on a solid-state drive" ([winfr][h-winfr]). Advice: stop using the drive and image it first.
- **Encryption.** See BitLocker in H.2.5. EFS and compressed `$DATA` are not decoded.
- **Secure deletion, fragmentation, ReFS.** Overwritten data cannot be read back; deep scan is reliable only for contiguous data; ReFS is unsupported (reason above).

#### H.2.7 Result model

Each found item carries: source, name and path (`Option`), size, the dates that survived, its extents, a **Condition** and a **Verification**.

- **Condition** (an enum, matched exhaustively):
  - *Intact*: every extent is free and unclaimed.
  - *PartiallyOverwritten*: some extents are reused or all-zero.
  - *Unrecoverable*: every extent is reused or zeroed, there is no runlist, or the data is compressed or encrypted. A reason is always given.
- **Verification**: StructureValid, StructureInvalid(offset) or NotCheckable. A free cluster may have been reused and freed again, so "Intact + NotCheckable" is shown as "intact by allocation, content not verified".

Restore follows spec rule 2: the user confirms a list (path, size, condition, verification, destination). Collisions get a suffix; nothing is overwritten. A report (JSON, Markdown) and an audit entry are written.

#### Crates

| Crate | Version / last release | License | Maintenance | Unsafe | Decision |
|---|---|---|---|---|---|
| [mft](https://crates.io/crates/mft) | 0.11.0 / 2026-12-05 | MIT/Apache-2.0 | Active, 21 versions | `#![forbid(unsafe_code)]` in lib.rs | **Use.** It parses deleted records "until their record is reused", data runs, `$UsnJrnl`, `$I30` slack and `$LogFile` ([mft][h-mft]). Wrapped in candor-fs-parsers. Its default feature `mft_dump` is turned off. |
| [ntfs](https://crates.io/crates/ntfs) | 0.4.0 / 2023-06-13 | MIT OR Apache-2.0 | Quiet since 2023 | `#![forbid(unsafe_code)]` | **Alternative.** Read-only. `NtfsFile::new` checks the signature, fixups and sizes but not `IN_USE` ([file.rs][h-ntfsfile]), so deleted records can be opened by number. No compression or encryption support ([README][h-ntfsrd]). |
| [fatfs](https://crates.io/crates/fatfs) | 0.3.6 / 2023-01-17 | MIT | Quiet since 2023 | Measure with cargo-geiger in Phase 1 | **Test dev-dependency only.** Formats volumes, creates and removes files ([README][h-fatfs]). `remove` frees the chain and sets 0xE5 only ([dir.rs][h-fatdir]), so it does not mimic the reported Windows high-word clearing. Candor's own parser reads deleted entries. |
| exFAT: [exfat](https://crates.io/crates/exfat) 0.1.0 (2023-03-05), [exfat-fs](https://crates.io/crates/exfat-fs) 0.1.3 (2025-06-08), [embedded-exfat](https://crates.io/crates/embedded-exfat) 0.4.0, [exfat-slim](https://crates.io/crates/exfat-slim) 0.7.0, [rust-fs-exfat](https://crates.io/crates/rust-fs-exfat) 0.4.0 (first published 2026-12-17; its crates.io description says "read-only salvage") | see left | MIT (exfat, exfat-fs, embedded-exfat, rust-fs-exfat); Apache-2.0 (exfat-slim) | Young or embedded-only | Not measured | **Rejected.** None is established for scanning deleted entries. Candor writes its own exFAT parser from the spec and fuzzes it. |
| [ferrosys](https://crates.io/crates/ferrosys) | 0.9.0 / 2026-12-03 (first published 2026-07-21) | MIT OR Apache-2.0 | New, active | Measure | **Optional test tool.** It formats exFAT images ([README][h-ferro]). |
| [vhdx](https://crates.io/crates/vhdx) 0.1.0 (2023-09-30), [vhd](https://crates.io/crates/vhd) 0.1.1 (2026-06-28, legacy VHD, read-only) | see left | MIT OR Apache-2.0 / Apache-2.0 | One or two releases | Not measured | **Rejected for v1.** VHD and VHDX are read-only attached instead. |
| NTFS writers: [rust-fs-ntfs](https://crates.io/crates/rust-fs-ntfs) 0.12.0 (first published 2026-10-06), [fs-pc](https://crates.io/crates/fs-pc) 0.2.8 | 2026-12 | MIT OR Apache-2.0 / MIT | Weeks old | Not measured | **Not relied on.** No established pure-Rust NTFS writer exists, so Windows is the oracle for NTFS images. |
| [windows](https://crates.io/crates/windows) | 0.101.0 / 2026-11-30 | MIT OR Apache-2.0 | Microsoft | FFI, wrapped in safe functions | Features `Win32_Storage_Vss`, `Win32_Storage_Vhd`, `Win32_Storage_FileSystem`, `Win32_System_Com`. The shell feature name is confirmed in Phase 4. |
| [sha2](https://crates.io/crates/sha2) / [crc32fast](https://crates.io/crates/crc32fast) | 0.11.3 / 2026-11-30; 1.5.6 / 2026-11-24 | MIT OR Apache-2.0 | Active | sha2: no unsafe_code lint in lib.rs; measure both with cargo-geiger in Phase 1 | Image sidecars and metrics; PNG and ZIP CRC checks. |
| [libfuzzer-sys](https://crates.io/crates/libfuzzer-sys) (with cargo-fuzz 0.13.2) | 0.4.13 / 2026-06-04 | (MIT OR Apache-2.0) AND NCSA | rust-fuzz | FFI | **Use** for the targets in `fuzz/`, run on Linux. |
| afl 0.19.2, bolero 0.13.7 | 2026-12-05; 2026-10-03 | Apache-2.0; MIT | Active | n/a | **Not chosen.** afl.rs supports Linux and macOS only ([book][h-afl]). For bolero-style corpus replay with `cargo test` ([bolero][h-bolero]), a plain test is enough. |

> **For a C# developer:** a dev-dependency such as `fatfs` is like a NuGet reference in a test project: it never ships.

#### OS interfaces and admin rights

| Interface | Used for | Admin |
|---|---|---|
| Shell `IShellFolder`, `IContextMenu` ("undelete"), `IDataObject`/`IDropTarget`; reading the user's own `$Recycle.Bin\<SID>` | Recycle Bin | No |
| `IVssBackupComponents` (`Query`, `GetSnapshotProperties`), reading the snapshot device | Shadow copies | Yes: VSS requester rule |
| `CreateFileW` and `ReadFile` on `\\.\X:` / `\\.\PhysicalDriveN`; `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`; `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`; `FSCTL_ALLOW_EXTENDED_DASD_IO`; `FSCTL_GET_NTFS_VOLUME_DATA` ([doc][h-ntfsvd]); `FSCTL_GET_VOLUME_BITMAP` ([doc][h-volbm], live cross-check only) | Raw scans and imaging | Yes |
| `OpenVirtualDisk`, `AttachVirtualDisk` (read-only), `DetachVirtualDisk` | VHD/VHDX sources | Yes: `SE_MANAGE_VOLUME_PRIVILEGE` |
| `GetVolumePathNameW`, `GetVolumeNameForVolumeMountPointW` | Destination check | No |
| Plain file read of a `.img`/`.dd` image | Image scans | No |

#### Tests

**Unit and property tests (no admin):**

- Golden byte vectors for `$I` v1 and v2.
- Runlist edge cases: zero-length runs, negative offsets, sparse runs.
- exFAT `SetChecksum`, the FAT long-file-name checksum, and path rebuilds with cycles and reused parents.
- For each carving validator: valid files, files truncated at every chunk boundary, and files with a single flipped bit.
- Properties (proptest 1.12.0):
  - a runlist that is encoded and then decoded gives the same extents;
  - Intact is never reported when any extent is in use;
  - no parser panics on arbitrary bytes.

**Fuzzing.** `fuzz/` has a target per parser entry point (NTFS boot sector, FILE record, runlist; exFAT boot sector, entry set; FAT boot sector, directory entry; `$I`; each validator). cargo-fuzz "only works ... on Unix-like operating systems (not Windows)" and needs nightly ([cargo-fuzz][h-cfuzz]). candor-fs-parsers makes no OS calls, so fuzzing runs on Linux CI: short runs on every PR and longer runs nightly. The corpus and crash inputs are committed; `cargo test` on Windows replays them.

**Recovery image tests** (built by candor-testkit and xtask; never on real drives):

| Image | How it is built | Admin |
|---|---|---|
| FAT32, synthetic | fatfs formats a buffer or temp file, writes the files and deletes them. | No |
| exFAT, synthetic | ferrosys or a small testkit builder, with deletion simulated by clearing InUse. Labelled "synthetic", because it encodes our own model of deletion. | No |
| NTFS, exFAT, FAT32, Windows-made (the reference) | xtask creates a VHDX with virtdisk `CreateVirtualDisk` (page not opened; verify). `New-VHD` needs the Hyper-V module ([New-VHD][h-newvhd]). xtask attaches it, runs `Format-Volume` and the scenario, detaches, converts to raw. GitHub Windows runners "run as administrators with User Account Control (UAC) disabled" ([GitHub][h-gh]). A few small images are committed zstd-compressed (`zstd` 0.13.6, BSD-3-Clause, xtask only). | Yes (CI, or an opt-in local run) |
| NTFS from Linux (fuzz seeds only) | `mkntfs -F -f` on an image file ([mkntfs][h-mkntfs]). ntfs-3g is GPL v2+ ([ntfs-3g][h-ntfs3g]) and runs at test time only; it is never bundled. Deleting files requires mounting the image with sudo. | sudo in CI |

**Scenarios** (each one on every file system where it applies):

| # | Scenario | Expected condition |
|---|---|---|
| S1 | Small NTFS file with resident data, deleted | Intact |
| S2 | Large contiguous file, deleted | Intact |
| S3 | Fragmented file, deleted (fragmentation confirmed before deleting, else skipped with a message) | NTFS Intact; FAT32 and carving: StructureInvalid |
| S4 | S2, then partly overwritten | PartiallyOverwritten |
| S5 | Freed clusters zeroed (TRIM-like) | Unrecoverable ("likely trimmed") |
| S6 | Quick format after S2 | Only carving finds anything |
| S7 | Shell delete to the Recycle Bin, and Shift+Delete | `$I`/`$R` pair found; nothing in the bin |

**Measurement.** Each image has a ground-truth manifest (path, size, SHA-256, extents, scenario, expected condition from comparing final image bytes with the originals). The harness computes, prints and writes to `target/recovery-metrics.json` (a CI artifact):

- found / deleted;
- byte-exact SHA-256 matches / deleted;
- names recovered and full paths recovered;
- condition accuracy, with a confusion matrix;
- false positives.

Nothing is estimated.

**Gates:**

- Synthetic S1 and S2 recover 100% byte-exact.
- Synthetic S5 is 100% Unrecoverable.
- Windows-made results must not drop below the committed baseline.

#### Sources

- Microsoft: [h-winfr] · [h-fh] · [h-kbbackup] · [h-od] · [h-vsssec] · [h-vssq] · [h-vssprop] · [h-wmisc] · [h-vssadmin] · [h-cf] · [h-geom] · [h-gvpn] · [h-gvn] · [h-ntfsvd] · [h-volbm] · [h-fsutil] · [h-avd] · [h-avdf] · [h-exfat] · [h-usn] · [h-newvhd] · [h-ont]
- Formats and forensics: [h-libyal] · [h-champ] · [h-ntfsrec] · [h-ntfsfn] · [h-ntfssi] · [h-ntfsah] · [h-ntfsdr] · [h-ntfsbm] · [h-sans] · [h-ffhw] · [h-trim] · [h-png] · [h-zip]
- Tools and CI: [h-photorec] · [h-testdisk] · [h-recuva] · [h-rstudio] · [h-dmde] · [h-mkntfs] · [h-ntfs3g] · [h-gh] · [h-cfuzz] · [h-afl] · [h-bolero]
- Crate repositories: [h-mft] · [h-ntfsrd] · [h-ntfsfile] · [h-fatfs] · [h-fatdir] · [h-ferro]
- crates.io: `https://crates.io/crates/<name>` and its API `https://crates.io/api/v1/crates/<name>` for every crate named in the crate table (version, release date, license; checked 2026-12-19).

[h-winfr]: https://support.microsoft.com/en-us/windows/recover-lost-files-on-windows-61f5b28a-f5b8-3cc2-0f8e-a63cb4e1d4c4
[h-fh]: https://support.microsoft.com/en-us/windows/backup-and-restore-with-file-history-7bf065bf-f1ea-0a78-c1cf-7dcf51cc8bfc
[h-kbbackup]: https://support.microsoft.com/en-us/topic/kb5032038-overview-of-windows-backup-as-installed-in-windows-10-and-windows-11-bd264359-4180-4541-a09f-738420f9900d
[h-od]: https://support.microsoft.com/en-us/office/restore-deleted-files-or-folders-in-onedrive-949ada80-0026-4db3-a953-c99083e6a84f
[h-vsssec]: https://learn.microsoft.com/en-us/windows/win32/vss/security-considerations-for-requestors
[h-vssq]: https://learn.microsoft.com/en-us/windows/win32/api/vsbackup/nf-vsbackup-ivssbackupcomponents-query
[h-vssprop]: https://learn.microsoft.com/en-us/windows/win32/api/vss/ns-vss-vss_snapshot_prop
[h-wmisc]: https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vsswmi/win32-shadowcopy
[h-vssadmin]: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-list-shadows
[h-cf]: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
[h-geom]: https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_drive_geometry_ex
[h-gvpn]: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamew
[h-gvn]: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumenameforvolumemountpointw
[h-ntfsvd]: https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_ntfs_volume_data
[h-volbm]: https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_volume_bitmap
[h-fsutil]: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior
[h-avd]: https://learn.microsoft.com/en-us/windows/win32/api/virtdisk/nf-virtdisk-attachvirtualdisk
[h-avdf]: https://learn.microsoft.com/en-us/windows/win32/api/virtdisk/ne-virtdisk-attach_virtual_disk_flag
[h-exfat]: https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification
[h-usn]: https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals
[h-newvhd]: https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vhd
[h-ont]: https://devblogs.microsoft.com/oldnewthing/20110901-00/?p=9753
[h-libyal]: https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Recycle.Bin%20file%20formats.asciidoc
[h-champ]: https://leahycenterblog.champlain.edu/?p=1250
[h-ntfsrec]: https://flatcap.github.io/linux-ntfs/ntfs/concepts/file_record.html
[h-ntfsfn]: https://flatcap.github.io/linux-ntfs/ntfs/attributes/file_name.html
[h-ntfssi]: https://flatcap.github.io/linux-ntfs/ntfs/attributes/standard_information.html
[h-ntfsah]: https://flatcap.github.io/linux-ntfs/ntfs/concepts/attribute_header.html
[h-ntfsdr]: https://flatcap.github.io/linux-ntfs/ntfs/concepts/data_runs.html
[h-ntfsbm]: https://flatcap.github.io/linux-ntfs/ntfs/files/bitmap.html
[h-sans]: https://sans.org/blog/fat-and-fat-directory-entries
[h-ffhw]: https://www.forensicfocus.com/forums/general/deleted-fat-files-first-cluster-addr-high-word-gets-cleared/
[h-trim]: https://blog.elcomsoft.com/2025/06/what-trim-drat-and-dzat-really-mean-for-ssd-forensics/
[h-png]: https://www.w3.org/TR/png-3/
[h-zip]: https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
[h-photorec]: https://www.cgsecurity.org/wiki/PhotoRec
[h-testdisk]: https://github.com/cgsecurity/testdisk
[h-recuva]: https://www.ccleaner.com/recuva
[h-rstudio]: https://www.r-studio.com/
[h-dmde]: https://dmde.com/
[h-mkntfs]: https://manpages.debian.org/bookworm/ntfs-3g/mkntfs.8.en.html
[h-ntfs3g]: https://github.com/tuxera/ntfs-3g
[h-gh]: https://docs.github.com/en/actions/reference/runners/github-hosted-runners
[h-cfuzz]: https://github.com/rust-fuzz/cargo-fuzz
[h-afl]: https://github.com/rust-fuzz/book/blob/master/src/afl/setup.md
[h-bolero]: https://github.com/camshaft/bolero/blob/master/book/src/features/corpus-replay.md
[h-mft]: https://github.com/omerbenamram/mft
[h-ntfsrd]: https://github.com/ColinFinck/ntfs
[h-ntfsfile]: https://github.com/ColinFinck/ntfs/blob/master/src/file.rs
[h-fatfs]: https://github.com/rafalh/rust-fatfs
[h-fatdir]: https://github.com/rafalh/rust-fatfs/blob/v0.3.6/src/dir.rs
[h-ferro]: https://github.com/gregordinary/ferrosys

## Architecture

### Capabilities I and J

| Capability | Feasibility | Limits and reason |
|---|---|---|
| I. Reports, history, automation | **Partial** | Reports, history, exclusions: no limit. Scheduling: a standard user registering a task for their own account without a password must use interactive or S4U logon ([Task Scheduler security contexts](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)). We use the interactive token and store no password, so runs happen only while the user is signed in (`/it` in [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create)). The schtasks page also says "Only Administrators can schedule tasks" (System-account section); this conflict stays (unverified) until a Phase 5 test on a standard account. |
| J. Logging and limits | **Reliable** | All in our own process and files; the audit log is tamper-evident, not tamper-proof. |

**Existing tools.** [Storage Sense](https://learn.microsoft.com/en-us/windows/configuration/storage/storage-sense) deletes temp files, old Recycle Bin items and Downloads and offloads OneDrive content on a cadence or when space is low. [cleanmgr](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cleanmgr) stores profiles with `/sageset:n`, runs them with `/sagerun:n`; it is scheduled with Task Scheduler. Neither page describes a per-item deletion record.

**Admin rights for I and J:** none. All files and user tasks live in the user profile.

### Workspace layout

| Crate | Responsibility | May depend on |
|---|---|---|
| candor-core | All logic (scan model, accounting, rules, plans, history, reports, limitations); no UI, no OS calls. | candor-os, candor-rules, candor-fs-parsers |
| candor-os | Traits and OS-neutral types for OS capabilities. | candor-fs-parsers (`BlockSource` trait only) |
| candor-os-windows | Windows implementation of candor-os. | candor-os, windows (the one binding crate) |
| candor-fs-parsers | Pure parsers (NTFS MFT, exFAT, FAT32, `$I`, signatures) over `BlockSource`. | no OS crates |
| candor-rules | Rule schema, loader, validation; data in `/rules`. | serde, toml |
| candor-cli, candor-gui | Thin front ends and composition roots. | candor-core, candor-os-windows (cfg(windows)) |
| candor-elevated | One-shot elevated helper. | candor-core (policy), candor-os-windows |
| candor-testkit | Temp trees, fakes, image builders, sandbox guard (dev only). | candor-os, candor-fs-parsers, tempfile |
| xtask, fuzz/ | Dev tooling; fuzz targets over parsers and rule loader. | as needed |

```mermaid
graph TD
  cli[candor-cli] --> core[candor-core]
  gui[candor-gui] --> core
  elev[candor-elevated] --> core
  cli --> win[candor-os-windows]
  gui --> win
  elev --> win
  core --> os[candor-os]
  core --> rules[candor-rules]
  core --> fsp[candor-fs-parsers]
  win --> os
  os --> fsp
  tk[candor-testkit] --> os
```

An xtask `cargo tree` check fails CI if candor-core gains a `windows` dependency.

**Why candor-fs-parsers is separate:** it parses untrusted bytes; being pure, it is fuzzable without a disk and forbids unsafe code.

**Cargo features.** Cargo builds a dependency with the union of all features enabled on it, so features must be additive ([Cargo features](https://doc.rust-lang.org/cargo/reference/features.html)). Only two: `candor-os/fakes` (testkit) and `candor-core/mft`. Versions and lints are shared via `[workspace.dependencies]` and `[workspace.lints]` ([Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html)).

> **For a C# developer:** a crate is a project (one assembly); a workspace is a solution. A trait is an interface. No DI container: `main` builds the Windows implementations and passes them in as generic parameters or `Box<dyn Trait>`. Features resemble conditional compilation symbols, unified across the build.

### Data model

| Type | Main fields and notes |
|---|---|
| Volume | GUID path, mount points, fs kind, total, free, cluster size, media kind, is_system |
| ScanRequest | roots, exclusion snapshot, LinkPolicy, method (Walk, Mft), budgets, CancelToken |
| ScanSession | id, times, status, counters, node arena, unreadable list, limitations |
| Node | parent, first_child, next_sibling (u32), name (NameId), kind (File, Dir, Symlink, Junction, OtherReparse, CloudPlaceholder), logical size, allocated size, attributes, modified, accessed, link count; no path stored. |
| FileKey | volume serial + 128-bit file ID; together they identify a file on one computer ([FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)). Kept for link count > 1 and for every plan item. |
| SizeAccount | logical, allocated, files, dirs, by type, shared-link bytes; a hard-linked file is charged once. |
| LinkPolicy | symlinks NeverFollow; junctions NeverFollow, target recorded; hard links CountOnce; a visited-FileKey set stops double entry. |
| ScanIssue | path, operation, kind (AccessDenied, SharingViolation, NotFound, PathTooLong, CloudNotExpanded, ReparseNotFollowed, LastAccessNotSuppressed, Other), OS code; reported, never skipped silently (same type as A.4.2). |
| Finding | id, RuleRef, RiskLevel (Safe, Review, Advanced), items, ExpectedBenefit, Measurement |
| ExpectedBenefit / Measurement | bytes, Measured or Estimated, explanation key / before, after, method, time; Rule 10. |
| Recommendation | Finding, action (RecycleBin, Quarantine, PermanentDelete, OsMechanism, ReportOnly), preselected; review never preselected. |
| RuleRef | rule id, rule version, rule-set version and hash |
| CleanupPlan | id, items (path, FileKey, logical, allocated, reason key, risk, action, cloud warning), totals, excluded count; the dry-run output: every item, size, reason. |

**Sync-root detection and warning (rule 7).** A file can be fully local (no recall attribute) and still be synced, so attributes are not enough. For every plan item the executor's planner calls [`CfGetSyncRootInfoByPath`](https://learn.microsoft.com/windows/win32/api/cfapi/nf-cfapi-cfgetsyncrootinfobypath) on the path; the call fails when the file "is not underneath a cloud files sync root" and otherwise returns the provider information (Windows 10 1709 or later, desktop apps). The result is cached per folder, so one call covers a directory's files. On success the item's `cloud warning` field holds the provider name; the call opens no file content, so nothing is downloaded. Sync clients that do not register with the Cloud Files API are not detected this way (unverified which ones; a Limitation is shown when a known client folder, such as a configured Dropbox or Google Drive path, is in scope). Warning text, shown on the item and again on the confirm screen, never pre-confirmed: "This file is in a folder synced by <provider>. Deleting it here also deletes it from the cloud and from your other devices. Candor's quarantine keeps only this PC's copy." Cloud-warned items are never Safe and never pre-selected.
| ConfirmedPlan | plan id, plan hash (SHA-256 of canonical JSON), confirmed items, time, channel; only creatable from a CleanupPlan plus the user's confirmation of that hash. |
| ActionResult | item, outcome (Done, Skipped(reason), Failed(error)), audit seq; freed space measured per volume. |
| QuarantineEntry | see "Quarantine, Recycle Bin and undo" |
| HistoryRecord | id, kind (Scan, Cleanup, Restore, ScheduledScan), time, rule refs, bytes freed, measurements, report paths, audit head hash |
| ProcessSample, AppGroup, StartupItem, InstalledProgram, DriveHealth | Owned by parts C, D, E, F; keys: pid + start time (pids are reused), previous state for every toggle, size as Measured or Reported, last use or Unknown |
| RecoveryCandidate | source, name, original path (optional), size, times, Condition (Intact, PartiallyOverwritten, Unrecoverable), verification; part H |
| Limitation | what, why, how_to_enable (message keys), severity; Part J. |

**Memory per node.** Nodes live in one `Vec<Node>` indexed by `u32`; names go to an interner (byte buffer plus name-to-`NameId` map). For N nodes and U distinct names of average L bytes: `N × size_of::<Node>() + U × (L + per-name overhead) + side tables`. A Phase 1 unit test asserts `size_of::<Node>()`; the real total is measured with the budget harness, not estimated here. A `PathBuf` per node would repeat parent bytes in every child and allocate per node; paths are rebuilt from parent links only when needed.

> **For a C# developer:** no garbage collector. Objects pointing at parents fight ownership rules and cost one allocation each; an arena (list plus integer indexes) has one owner and no cycles, like a struct array in C#.

### OS abstraction

Traits return typed errors and take a `CancelToken` where they can block.

| Trait | Purpose | Windows notes |
|---|---|---|
| VolumeSource | Volumes; enumerate one directory without following reparse points or hydrating cloud files | Storage part (A). |
| ContentReader, PathProbe | Read bytes of a non-cloud file for hashing; read a path's attributes only (shortcut targets), never opening content | Storage part (A). |
| FileIdentity | FileKey, link count, attributes, by handle | `GetFileInformationByHandleEx(FileIdInfo)`: the 64-bit ID is not guaranteed unique on ReFS and FAT IDs can change ([BY_HANDLE_FILE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information)). |
| CloudPlaceholderInfo, RecycleBin, ProcessMonitor, StartupStore, ServiceStore, TaskStore, InstalledSoftware, SignatureVerifier, DriveHealthSource, PowerSource | Read state; reversible toggles record the previous state; TaskStore also registers Candor's own tasks | Capability parts. |
| RawVolumeReader | Volume or image as read-only `BlockSource` | Admin for live volumes. |
| Elevation | Is elevated; run a named operation in the helper | Below. |
| KnownFolders | Local app data, Downloads, temp | `SHGetKnownFolderPath`; the string is freed with `CoTaskMemFree` ([doc](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath)) inside a safe wrapper. |

**Later ports** add `candor-os-linux` and `candor-os-macos` with the same traits; candidate mechanisms (device + inode as FileKey, freedesktop trash, systemd and launchd) are (unverified) and researched when a port starts. A missing equivalent returns a `Limitation`. **Fakes**: candor-testkit implements every trait in memory, so core logic is tested on any OS.

### Error handling

Libraries use [thiserror](https://crates.io/crates/thiserror) enums; binaries use [anyhow](https://crates.io/crates/anyhow) only at the edge to add context and print the chain. Every variant carries operation, path or FileKey, OS code and source. One item's failure becomes `Failed` or a `ScanIssue`, never a stopped scan.

`[workspace.lints]` denies clippy `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `unimplemented`, `dbg_macro` (restriction group, allowed by default) and `missing_errors_doc` (pedantic) ([Clippy lints](https://clippy.rust-lang.org/master/index.html)) and rustc `missing_docs` ([rustc lints](https://doc.rust-lang.org/rustc/lints/listing/allowed-by-default.html)). The authoritative list (lints and `clippy.toml`) is the one under "Quality gates and dependency policy"; this paragraph only explains it.

**panic strategy.** Cargo defaults to `unwind`; tests and benches ignore the setting ([Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)). We keep `unwind`: a worker-thread bug returns an error from `join`, reported as a bug Limitation. Safety never relies on `Drop` after a panic; cleanup journals each step first ("Quarantine, Recycle Bin and undo").

> **For a C# developer:** no exceptions: fallible functions return `Result<T, E>` and `?` passes errors up. No null: `Option<T>`. A panic is like `Environment.FailFast`.

### Unsafe policy

Every crate declares `#![forbid(unsafe_code)]` except candor-os-windows and candor-elevated. There, each `unsafe` block is small, wrapped in a safe function, and has a `// SAFETY:` comment (clippy `undocumented_unsafe_blocks`); `multiple_unsafe_ops_per_block` keeps one operation per block. Handles close in `Drop`. Dependency unsafe: cargo-geiger in Phase 1.

> **For a C# developer:** `unsafe` is like P/Invoke in `unsafe {}`. `Drop` replaces `IDisposable` and always runs at end of scope.

### Elevation

1. Both binaries embed `requestedExecutionLevel level="asInvoker"` (runs at the starting process's level) ([application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)). Admins too run with a standard token by default ([How UAC works](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)).
2. For a named operation needing admin (raw volume read, Advanced mechanism, service change) the UI first shows operation and reason, then starts candor-elevated with `ShellExecuteExW`, verb `runas`, which prompts through UAC, and `SEE_MASK_NOCLOSEPROCESS` ([SHELLEXECUTEINFOW](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/ns-shellapi-shellexecuteinfow)).
3. IPC: the unelevated process creates a random-named pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, one instance, and a DACL granting only the current user's SID. Never a NULL descriptor: the default grants read to Everyone and anonymous ([CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea), [pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)). The helper checks the pipe server is its parent (API chosen in Phase 2).
4. One size-limited JSON request (schema version, closed set of typed operations, unknown fields rejected), one response, exit. No service.
5. Confused deputy and TOCTOU: the helper reloads exclusions and protected-path policy itself, accepts only operation-specific targets (volume GUID path for raw reads, output on another volume), opens files without following reparse points, compares the FileKey with the ConfirmedPlan and acts on that handle only.

### Concurrency and performance

- **Scanning** is I/O-bound; Tokio's guide says it gives no advantage over an ordinary thread pool for reading many files ([Tokio tutorial](https://tokio.rs/tokio/tutorial)). Walker `std::thread`s pull directories from a bounded [crossbeam-channel](https://crates.io/crates/crossbeam-channel) queue (multi-producer multi-consumer). CPU work uses [rayon](https://docs.rs/rayon/latest/rayon/).
- **Progress** goes to the UI over throttled `std::sync::mpsc`; the GUI thread never scans. **Cancellation**: a cloneable `CancelToken` (atomic flag, deadline) checked between entries and plan items.
- **Low priority**: `PROCESS_MODE_BACKGROUND_BEGIN` lowers resource scheduling priorities of the current process only and is not for processes that interact with the user; threads can use `SetThreadPriority` instead ([SetPriorityClass](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass)). Scheduled CLI runs use process mode; the GUI, thread mode on scan threads.
- **Own limits**: a Job Object with `JOB_OBJECT_LIMIT_PROCESS_MEMORY` (caps committed memory ([doc](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information))) and a CPU hard cap (`CpuRate` = percent × 100, Windows 8+ ([doc](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_cpu_rate_control_information))) is the safety net. Internal budgets act first: near budget the scanner keeps totals, drops small-file detail and reports a Limitation.
- **Measurement**: [criterion](https://crates.io/crates/criterion) benches; an xtask budget run over a synthetic tree of N million entries (fake enumerator) and an on-disk testkit tree, recording peak working set and peak commit from `GetProcessMemoryInfo` ([doc](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo), [counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters)), entries/s and CPU time. Budgets come from the first Phase 1 measurement, then CI guards them.

> **For a C# developer:** the core is synchronous; Rust async needs a runtime crate and suits sockets, not file calls. `Send`/`Sync` reject data races at compile time.

### Logging and audit (J)

- **Diagnostic log**: [tracing](https://crates.io/crates/tracing) events, [tracing-subscriber](https://crates.io/crates/tracing-subscriber) `json` feature (one JSON object per line), [tracing-appender](https://crates.io/crates/tracing-appender) non-blocking writer with daily rolling and `max_log_files` (default: unlimited) ([builder source](https://raw.githubusercontent.com/tokio-rs/tracing/main/tracing-appender/src/rolling/builder.rs)).
- **Fields**: time, level, event, session, rule id, risk, path, FileKey, decision and reason, bytes, OS code, error chain. Paths are logged; file contents never. Location `%LOCALAPPDATA%\Candor\logs`; proposed retention 14 daily files, configurable.
- **Audit log** `%LOCALAPPDATA%\Candor\audit\*.jsonl`: append-only, one record per deletion, quarantine, restore or OS mechanism run; never pruned. Each record has a sequence number and `prev_hash` = SHA-256 of the previous record's exact bytes; a new file starts from the previous file's last hash. `candor audit verify` recomputes it, detecting edits, removals and reordering. A writer could rebuild the whole chain, so HistoryRecords and reports keep the head hash too.
- **Limitation**: each "cannot" is a value with what, why and how to enable ("cannot read the MFT; needs admin; run elevated"), shown by CLI, GUI, reports and history.

### History, reports and automation (I)

- **History**: SQLite via [rusqlite](https://crates.io/crates/rusqlite) with `bundled`, suggested for Windows ([README](https://raw.githubusercontent.com/rusqlite/rusqlite/master/README.md)); SQLite is public domain ([copyright](https://www.sqlite.org/copyright.html)). Chosen over JSON-lines files for queries by date, volume and rule (free-space trend, before/after) and transactions. Cost: C code in the build (MSVC is installed). The audit log stays separate from the database.
- **Reports**: Markdown and self-contained HTML for people; JSON with `schema_version` and a schema in `docs/schemas/`. Insta snapshots pin the output.
- **Scheduled scans**: TaskStore registers a task in `\Candor\` through `ITaskService`, current user, interactive token, run level LUA, allowed without a password from a low-privilege process (security contexts page above). Action: `candor-cli scan --report-only --profile <name>`; it changes nothing.
- **Scheduled cleaning**: off by default; a separate task when `schedule.clean.enabled = true`; only Safe rules the user listed; skips files in use and cloud files; full plan, history and audit. Needs the user's decision on rule 2 (questions).
- **Exclusion list** `%LOCALAPPDATA%\Candor\exclusions.toml`: normalized paths (case-insensitive) plus FileKeys. Checked at plan time, re-checked per item just before execution, and in candor-elevated.

```toml
schema_version = 1
[[path]]
path = 'D:\Projects'
scope = "subtree"   # or "exact"
[[rule]]
id = "browser.chrome.cache"
```

### Internationalization

Interface text lives in Fluent `.ftl` files under `i18n/<locale>/`, shared by CLI, GUI, reports and Limitations. [Fluent](https://projectfluent.org/) allows asymmetric translations. [fluent-bundle](https://docs.rs/fluent-bundle/latest/fluent_bundle/) loads `FluentResource` text into a `FluentBundle`; its docs call it mid-level. Rejected: [rust-i18n](https://crates.io/crates/rust-i18n) (YAML compiled in at build time). A test checks every key in every shipped locale.

### Configuration

`%LOCALAPPDATA%\Candor\config.toml`, parsed with [toml](https://crates.io/crates/toml) and serde, with `schema_version`. Unknown keys are errors; older versions migrate after a backup; newer ones are refused. Portable build: files beside the executable.

### Privacy guarantees

Rule 9: no workspace crate opens sockets, and `deny.toml` `[bans] deny` lists HTTP and socket crates (reqwest, hyper, ureq, curl, mio); cargo-deny fails CI if one appears in the graph, and `wrappers` admits a banned crate only as a direct dependency of named crates ([cargo-deny bans](https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html)).

### Crates for this area

crates.io API, 2026-12-19. "geiger" = measure with cargo-geiger in Phase 1.

| Crate | Version | Newest | License | Maintenance | Unsafe | Why / alternatives |
|---|---|---|---|---|---|---|
| [thiserror](https://crates.io/crates/thiserror) / [anyhow](https://crates.io/crates/anyhow) | 2.0.21 / 1.0.105 | 2026-09-23 / 11-23 | MIT OR Apache-2.0 | active | geiger | Library errors / binary edge. |
| [tracing](https://crates.io/crates/tracing) / [-subscriber](https://crates.io/crates/tracing-subscriber) / [-appender](https://crates.io/crates/tracing-appender) | 0.1.45 / 0.3.24 / 0.2.6 | 2026-12-14/14/15 | MIT | active | geiger | Structured JSON events, rolling files. |
| [rusqlite](https://crates.io/crates/rusqlite) | 0.44.0 | 2026-12-10 | MIT | active | FFI to C SQLite | History. JSON lines rejected (no queries). |
| [toml](https://crates.io/crates/toml) / [serde](https://crates.io/crates/serde) / [serde_json](https://crates.io/crates/serde_json) | 1.2.3 / 1.0.230 / 1.0.157 | 2026-11-25 / 12-08 / 12-07 | MIT OR Apache-2.0 | active | toml `#![forbid(unsafe_code)]` ([lib.rs](https://raw.githubusercontent.com/toml-rs/toml/main/crates/toml/src/lib.rs)); serde: geiger | Config, rules, reports. |
| [fluent-bundle](https://crates.io/crates/fluent-bundle) | 0.16.0 | 2025-05-22 | Apache-2.0 OR MIT | slow, 0.x | geiger | Runtime .ftl. |
| [rayon](https://crates.io/crates/rayon) | 1.12.0 | 2026-04-14 | MIT OR Apache-2.0 | active | geiger | CPU work. |
| [crossbeam-channel](https://crates.io/crates/crossbeam-channel) | 0.5.17 | 2026-09-05 | MIT OR Apache-2.0 | active | geiger | MPMC work queue. |
| [sha2](https://crates.io/crates/sha2) | 0.11.3 | 2026-11-30 | MIT OR Apache-2.0 | active | geiger | The one hash (SHA-256): dedupe, quarantine manifest, plan, audit, image sidecars. |
| [windows](https://crates.io/crates/windows) | 0.101.0 | 2026-11-30 | MIT OR Apache-2.0 | active, Microsoft | FFI, wrapped | The one binding crate; candor-os-windows and helper only. windows-sys not used. |
| [tempfile](https://crates.io/crates/tempfile), [proptest](https://crates.io/crates/proptest), [insta](https://crates.io/crates/insta), [criterion](https://crates.io/crates/criterion) | 3.27.0 / 1.12.0 / 1.49.0 / 0.8.2 | 2026-03-11 / 10-10 / 10-03 / 02-04 | MIT OR Apache-2.0; insta Apache-2.0 | active | geiger (dev only) | divan (0.1.21, 2025-04-10) rejected: older release. |

### Testing strategy

- **Unit tests** in every crate, against fakes.
- **Property tests** ([proptest](https://crates.io/crates/proptest)): size accounting (each FileKey charged once in any walk order; allocated ≥ 0; parent = sum of children; Walk and Mft agree on one image); rule matching (matches only inside roots, never in excluded or unruled paths; adding an exclusion never adds a match); any item change alters the plan hash.
- **Integration tests** on temp trees ([tempfile](https://crates.io/crates/tempfile)) on NTFS: hard links (counted once); junctions via `mklink /J` ([mklink](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/mklink); no-admin creation (unverified), probed); symlinks, which need `SeCreateSymbolicLinkPrivilege` (Administrators by default ([policy](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/create-symbolic-links))) or Developer Mode with `SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE` ([CreateSymbolicLinkW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createsymboliclinkw)), else skipped with a Limitation; sparse files via `FSCTL_SET_SPARSE` ([doc](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_sparse)); compressed files via `FSCTL_SET_COMPRESSION` (LZNT1; unsupported on ReFS ([doc](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_compression))).
- **Cloud placeholders** need a sync provider. Optional: Microsoft's Cloud Mirror sample (not production code) ([cloud sync engine](https://learn.microsoft.com/en-us/windows/win32/cfapi/build-a-cloud-file-sync-engine)). Otherwise skipped and reported; placeholder logic is tested with fakes.
- **Recovery** tests: section H. **Fuzzing** of parsers and rule loader: sections A.6, H and "Continuous integration", and "Build phases". **Snapshots** ([insta](https://crates.io/crates/insta)) for CLI text, JSON reports, Limitations. **CI**: "Continuous integration".
- **Never real data**: candor-testkit's `Sandbox` refuses (error, not panic) any path that does not resolve, by handle, inside its temp root, any temp root on the system volume (including `%TEMP%` on C:), and any raw read that is not an image file. A guard test asserts the profile, `%TEMP%`, `C:\Windows` and `\\.\C:` are rejected.
- **Read-only OS queries.** Tests that query the real OS (disk properties in F, processes in C, the service and task lists in D) never write to it and read no user files. They run only in CI jobs on hosted agents (a fresh VM per job) or locally behind the opt-in variable `CANDOR_REAL_OS_TESTS=1`; the default `cargo test` uses the fakes.
- **I and J tests**: audit verify catches edit, deletion, reordering; an exclusion added after planning skips the item; scheduled task registered and removed as a standard user; history migration round-trip; a Limitation per refused operation.

#### Sources

- Microsoft Learn: [Task Scheduler security contexts](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), [schtasks create](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create), [Storage Sense](https://learn.microsoft.com/en-us/windows/configuration/storage/storage-sense), [cleanmgr](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cleanmgr), [FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info), [BY_HANDLE_FILE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information), [SHGetKnownFolderPath](https://learn.microsoft.com/en-us/windows/win32/api/shlobj_core/nf-shlobj_core-shgetknownfolderpath), [application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests), [How UAC works](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works), [SHELLEXECUTEINFOW](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/ns-shellapi-shellexecuteinfow), [CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea), [pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), [SetPriorityClass](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass), [JOBOBJECT_EXTENDED_LIMIT_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information), [JOBOBJECT_CPU_RATE_CONTROL_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_cpu_rate_control_information), [GetProcessMemoryInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo), [PROCESS_MEMORY_COUNTERS](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters), [mklink](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/mklink), [Create symbolic links](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/create-symbolic-links), [CreateSymbolicLinkW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createsymboliclinkw), [FSCTL_SET_SPARSE](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_sparse), [FSCTL_SET_COMPRESSION](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_set_compression), [cloud sync engine](https://learn.microsoft.com/en-us/windows/win32/cfapi/build-a-cloud-file-sync-engine).
- Rust and tools: [Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html), [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html), [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html), [rustc lints](https://doc.rust-lang.org/rustc/lints/listing/allowed-by-default.html), [Clippy lints](https://clippy.rust-lang.org/master/index.html), [Tokio tutorial](https://tokio.rs/tokio/tutorial), [rayon](https://docs.rs/rayon/latest/rayon/), [fluent-bundle](https://docs.rs/fluent-bundle/latest/fluent_bundle/), [Project Fluent](https://projectfluent.org/), [cargo-deny bans](https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html), [tracing-appender builder](https://raw.githubusercontent.com/tokio-rs/tracing/main/tracing-appender/src/rolling/builder.rs), [toml lib.rs](https://raw.githubusercontent.com/toml-rs/toml/main/crates/toml/src/lib.rs), [rusqlite README](https://raw.githubusercontent.com/rusqlite/rusqlite/master/README.md), [SQLite copyright](https://www.sqlite.org/copyright.html).
- crates.io: [thiserror](https://crates.io/crates/thiserror), [anyhow](https://crates.io/crates/anyhow), [tracing](https://crates.io/crates/tracing), [tracing-subscriber](https://crates.io/crates/tracing-subscriber), [tracing-appender](https://crates.io/crates/tracing-appender), [rusqlite](https://crates.io/crates/rusqlite), [toml](https://crates.io/crates/toml), [rust-i18n](https://crates.io/crates/rust-i18n), [crossbeam-channel](https://crates.io/crates/crossbeam-channel), [criterion](https://crates.io/crates/criterion), [proptest](https://crates.io/crates/proptest), [tempfile](https://crates.io/crates/tempfile), [insta](https://crates.io/crates/insta); other table rows from the same API.

## Graphical interface options

**Feasibility on Windows: Reliable.** Tauri 2 with a Vue 3 frontend runs on Windows 10 and 11 through WebView2, which is preinstalled on Windows 10 (1803 and later) and newer ([Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)). Limits: the GUI needs the WebView2 runtime, and screen-reader quality must be tested by hand (see below).

### Options compared (checked 2026-12-19 on crates.io)

| Option | Version, date | License | Accessibility | Status |
|---|---|---|---|---|
| [tauri](https://crates.io/api/v1/crates/tauri) 2 + Vue 3 | 2.13.1, 2026-12-12 | Apache-2.0 OR MIT | WebView2 uses the Edge engine ([MS](https://learn.microsoft.com/en-us/microsoft-edge/webview2/)); Chromium has native UI Automation by default from Chrome 138 ([Chrome](https://developer.chrome.com/blog/windows-uia-support-update)); WebView2 with Narrator/NVDA (unverified) | Stable 2.x, MSRV 1.92 |
| [eframe](https://crates.io/api/v1/crates/eframe) (egui) | 0.38.1, 2026-12-15 | MIT OR Apache-2.0 | Optional AccessKit ([README](https://github.com/emilk/egui)) | Immediate mode; native look a non-goal; huge scroll areas "can be slow" |
| [iced](https://crates.io/api/v1/crates/iced) | 0.14.0, 2025-12-07 | MIT | Not in README | "experimental software" ([README](https://github.com/iced-rs/iced)) |
| [slint](https://crates.io/api/v1/crates/slint) | 1.19.1, 2026-11-24 | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | AccessKit in winit backend ([source](https://docs.rs/crate/i-slint-backend-winit/1.9.2/source/accesskit.rs)) | Royalty-free covers proprietary desktop apps but requires crediting Slint; GPLv3 requires source; paid tiers unpriced ([pricing](https://slint.dev/pricing)) |
| [dioxus](https://crates.io/api/v1/crates/dioxus) | 0.7.10, 2026-07-30 | MIT OR Apache-2.0 | As webview | Desktop uses the OS web view via wry ([docs](https://dioxuslabs.com/learn/0.7/guides/platforms/desktop/)) |
| [gpui](https://crates.io/api/v1/crates/gpui) | 0.3.0, 2026-12-09 | Apache-2.0 | AccessKit example | "pre-1.0", breaking changes ([README](https://github.com/zed-industries/gpui)) |
| [freya](https://crates.io/api/v1/crates/freya) | 0.5.4, 2026-11-22 | MIT | Not stated | No stability statement ([README](https://github.com/freya-rs/freya)) |
| [xilem](https://crates.io/api/v1/crates/xilem) | 0.5.0, 2026-12-03 | Apache-2.0 | AccessKit | "experimental" ([README](https://github.com/linebender/xilem)), MSRV 1.100 |
| [druid](https://crates.io/api/v1/crates/druid) | 0.8.3, 2023-02-28 | Apache-2.0 | - | "discontinued" ([README](https://github.com/linebender/druid)) |
| WinUI 3 via [windows-app](https://crates.io/api/v1/crates/windows-app) | 0.0.0, 2021-07-09 | MIT OR Apache-2.0 | - | Archived 2022-08-24 ([repo](https://github.com/microsoft/windows-app-rs)) |

All run on Windows except where the README does not say (freya, xilem). AccessKit's Windows adapter implements UI Automation ([AccessKit](https://github.com/AccessKit/accesskit)).

### Recommendation: Tauri 2 + Vue 3 (TypeScript)

Reasons: (1) the user knows Vue and JavaScript; (2) stable 2.x, MIT/Apache, no attribution duty (Slint) or experimental status (iced, Xilem, gpui); (3) accessibility rides on Chromium's UI Automation instead of a young toolkit layer; (4) large trees: TanStack Virtual virtualizes lists and grids in Vue ([TanStack](https://tanstack.com/virtual/latest/docs/introduction)), while egui warns huge scroll areas are slow. Fallback: eframe.

#### Design notes that enforce the safety rules

- **Thin layer.** `candor-gui` holds only Tauri command handlers that map IPC calls to `candor-core` calls and results to view models. It never calls the OS or touches files.
- **Trust boundary.** The WebView reaches Rust only through IPC ([Tauri security](https://v2.tauri.app/security/)). App commands are open to all windows by default; restrict them with `AppManifest::commands` and one capability per window, with no `remote` block ([capabilities](https://v2.tauri.app/security/capabilities/)).
- **Offline only.** Strict `csp`; Tauri adds nonces and hashes at build time and advises against remote scripts ([CSP](https://v2.tauri.app/security/csp/)). All assets bundled; no network plugins.
- **Destructive actions.** `candor-core` builds the confirmation list (item, size, reason) and returns a plan id; "execute" accepts only that id, so the frontend cannot invent a deletion.
- **Millions of nodes.** The frontend asks for one page of children of one node id, sorted by size; the tree is never sent whole.
- **Translatable text.** UI strings live in locale files shared with the CLI.

> **For a C# developer:** a Tauri command is like an ASP.NET controller action that the page calls by name, but in-process and without HTTP. There is no DI container: the handler receives shared state that Tauri manages, typed and checked at compile time.

#### Effect on "few crates" and cargo-deny

The `tauri` crate's Cargo.toml has about 47 dependency lines from `[dependencies]` to `[dev-dependencies]` (rough count on 2026-12-19, many optional or platform-specific; [Cargo.toml](https://raw.githubusercontent.com/tauri-apps/tauri/dev/crates/tauri/Cargo.toml)); the resolved Windows tree is measured with `cargo tree` in Phase 5. Mitigations: Tauri only in `candor-gui`; a stricter ban list for `candor-core`; duplicate-version warnings tolerated only in the GUI tree. The npm tree (Vite, Vue, `@tauri-apps/api`, TanStack Virtual) is invisible to cargo-deny, so the policy table covers npm packages too.

#### Tests

Command handlers against a fake core; every command appears in exactly one capability; built `index.html` has no external URL; manual Narrator and NVDA pass (recorded in PROGRESS.md); paging through a synthetic tree of millions of nodes from `candor-testkit`.

## Build environment

**Feasibility on Windows: Reliable.** Rust targets `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` are both Tier 1 with host tools ([rustc platform support](https://doc.rust-lang.org/rustc/platform-support.html)).

### Probed on this machine (2026-12-19, read-only)

Session **not elevated**; `New-VHD` and `Mount-DiskImage` cmdlets **exist** (whether each needs elevation: unverified, confirm in Phase 4); git remote is **Azure DevOps** (visualstudio.com), not GitHub, so CI targets Azure Pipelines first; free space C: 26.8 GB, D: 114.8 GB (probed 2026-12-19).

### Toolchain

| Tool | Purpose | Here | What the user runs |
|---|---|---|---|
| rustup + stable MSVC | compiler | **Missing** | `winget install --id Rustlang.Rustup`, then `rustup default stable-msvc` ([Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)) |
| `rust-toolchain.toml` | pins channel, components, targets ([rustup](https://rust-lang.github.io/rustup/overrides.html)) | Phase 1 adds it | none |
| nightly | cargo-fuzz only (`-Z` flags, [fuzz book](https://rust-fuzz.github.io/book/cargo-fuzz/setup.html)) | Missing | `rustup toolchain install nightly` |
| VS "Desktop development with C++" + Windows SDK | linker; `signtool` ships in the SDK ([SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)) | Installed | none |
| WebView2 runtime | GUI | Installed | none |
| Node.js | Vite needs 20.19+ or 22.12+ ([Vite](https://vite.dev/guide/)) | v22.15.0, OK | none |
| NSIS | installer; fetched by the bundler (unverified) | - | none |
| [cargo-deny](https://crates.io/api/v1/crates/cargo-deny) 0.22.3 (2026-12-03), [cargo-nextest](https://crates.io/api/v1/crates/cargo-nextest) 0.9.154 (2026-12-14), [cargo-llvm-cov](https://crates.io/api/v1/crates/cargo-llvm-cov) 0.9.4 (2026-12-06), [cargo-about](https://crates.io/api/v1/crates/cargo-about) 0.9.3 (2026-10-26), [cargo-geiger](https://crates.io/api/v1/crates/cargo-geiger) 0.14.0 (2026-10-12, MSRV 1.97) | checks, tests, coverage, licenses, unsafe | Missing | `cargo install --locked cargo-deny cargo-nextest cargo-llvm-cov cargo-about cargo-geiger` |
| [cargo-fuzz](https://crates.io/api/v1/crates/cargo-fuzz) 0.13.2 (2026-06-09) | fuzzing; its README says libFuzzer works "only on Unix-like operating systems (not Windows)" ([README](https://github.com/rust-fuzz/cargo-fuzz)), so it runs on Linux (CI agent or local Docker); Windows replays the corpus | Missing | `cargo install cargo-fuzz` |

cargo-audit 0.23.0 ([crates.io](https://crates.io/api/v1/crates/cargo-audit)) is not needed: cargo-deny's advisories check covers it ([checks](https://embarkstudios.github.io/cargo-deny/checks/index.html)). `cargo xtask ci` runs every gate. ARM64 builds only if the user asks; the VS ARM64 tools may be missing (unverified).

### Disk

`CARGO_TARGET_DIR` sets where build output goes; `CARGO_HOME` overrides `%USERPROFILE%\.cargo` ([Cargo env vars](https://doc.rust-lang.org/cargo/reference/environment-variables.html)). Put both, and `RUSTUP_HOME`, on D: before installing. Target-folder size is not documented: **measure** after the first Phase 1 and Phase 5 builds.

### What cannot be tested here, and what to do

| Test needs | Why not here | Plan |
|---|---|---|
| Admin: MFT scan, raw volume reads, VHD attach, service changes | Not elevated | CI hosted agents run as administrator ([Azure](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/hosted?view=azure-devops); GitHub: UAC disabled, [GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)). Locally: `cargo xtask test-elevated` from an elevated terminal. Tests use only `candor-testkit` VHD images, refuse the system volume and never open `\\.\PhysicalDriveN`. |
| ARM64 runtime | x64 machine | build-only check |
| Windows 10 | Windows 11 here; hosted images are Windows Server | manual check on a Windows 10 VM before release |

**Admin needs for this area:** none to build or test the non-elevated parts; elevated tests as above.

## Quality gates and dependency policy

**Feasibility: Reliable.**

| Gate | Command | Fails on |
|---|---|---|
| Format | `cargo fmt --all --check` | any diff |
| Lints | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | any warning |
| Docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` | any rustdoc warning |
| Tests | `cargo nextest run --workspace` + `cargo test --doc` | any failure |
| Dependencies | `cargo deny check` | advisory, license, ban or source violation |
| Unsafe | `forbid(unsafe_code)` in safe crates; geiger report | unsafe where forbidden |
| Frontend | `npm ci`, type check, unit tests, `npm audit` | errors, high-severity advisories |

Lints are set once in `[workspace.lints]` and each member opts in with `[lints] workspace = true` ([Cargo workspaces](https://doc.rust-lang.org/cargo/reference/workspaces.html)):

```toml
[workspace.lints.rust]
missing_docs = "deny"
unsafe_op_in_unsafe_fn = "deny"
[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
missing_errors_doc = "deny"
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
[workspace.lints.rustdoc]
broken_intra_doc_links = "deny"
missing_crate_level_docs = "deny"
```

`missing_docs` is a rustc lint, allowed by default ([rustdoc lints](https://doc.rust-lang.org/rustdoc/lints.html)). `clippy.toml` sets `allow-unwrap-in-tests`, `allow-expect-in-tests`, `allow-panic-in-tests`, `allow-indexing-slicing-in-tests` and `allow-dbg-in-tests` to true (options listed in [Clippy config](https://doc.rust-lang.org/stable/clippy/lint_configuration.html)). This block and this `clippy.toml` are the one authoritative lint list; "Error handling" and "Unsafe policy" refer to it. Every crate except `candor-os-windows` and `candor-elevated` declares `#![forbid(unsafe_code)]`.

> **For a C# developer:** like `TreatWarningsAsErrors` plus analyzers in `Directory.Build.props`. The unwrap/expect ban has no C# twin: they turn an expected `Result` error into a crash, so library code returns the error instead.

**cargo-deny decisions** (`deny.toml`): *licenses* - unlisted licenses are denied by default ([licenses cfg](https://embarkstudios.github.io/cargo-deny/checks/licenses/cfg.html)); allow MIT, Apache-2.0 (also WITH LLVM-exception), BSD-2/3-Clause, ISC, Zlib, Unicode-3.0, MPL-2.0 (file-level copyleft, files unmodified); GPL family and custom licenses denied, exceptions per crate only. *bans* - `multiple-versions = "warn"`; network and webview crates denied, with `wrappers` naming the only allowed parent ([bans cfg](https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html)); `xtask` adds a stricter check on `candor-core`'s own graph (mechanism fixed in Phase 1). *advisories* - vulnerable, unmaintained and yanked crates denied; each ignore has a dated reason. *sources* - crates.io only.

**Unsafe measurement:** cargo-geiger is maintained (0.14.0, 2026-10-12, needs Rust 1.97, [crates.io](https://crates.io/api/v1/crates/cargo-geiger)); it runs nightly as a report, counts go into the policy table.

**MSRV policy:** the stable version current at Phase 1 start, pinned in `rust-toolchain.toml` and set as `rust-version` in `[workspace.package]` (Clippy's `msrv` follows it, [Clippy config](https://doc.rust-lang.org/stable/clippy/lint_configuration.html)); at least the highest dependency MSRV (currently 1.95 for [sysinfo](https://crates.io/crates/sysinfo) 0.40.5 and the fallback [eframe](https://crates.io/crates/eframe) 0.38.1; [tauri](https://crates.io/crates/tauri) 2.13.1 needs 1.92), re-checked each phase. Raised only in its own commit.

**Dependency policy.** Rule: *prefer std, Microsoft's `windows` crates, and well-established crates; every addition is reviewed against this table* (`docs/DEPENDENCIES.md`):

| crate | purpose | version | license | last release | maintainers/org | unsafe | decision |
|---|---|---|---|---|---|---|---|
| tauri | GUI shell | 2.13.1 | Apache-2.0 OR MIT | 2026-12-12 | tauri-apps | measure with cargo-geiger in Phase 1 | accept, `candor-gui` only |
| tauri-build | GUI build script | 2.8.1 | Apache-2.0 OR MIT | 2026-12-12 | tauri-apps | measure | accept |
| windows | Win32 bindings | 0.101.0 | MIT OR Apache-2.0 | 2026-11-30 | Microsoft | FFI; measure | accept, `candor-os-windows` and `candor-elevated` |
| embed-resource | VERSIONINFO + manifest for CLI/helper | 3.0.12 | MIT | 2026-10-06 | nabijaczleweli | measure | accept |
| winresource | same | 0.1.34 | MIT | 2026-10-12 | BenjaminRi | measure | alternative |
| winres | same | 0.1.12 | MIT | 2021-09-28 | mxre | - | reject: stale |

Rows from crates.io ([tauri-build](https://crates.io/api/v1/crates/tauri-build), [windows](https://crates.io/api/v1/crates/windows), [embed-resource](https://crates.io/api/v1/crates/embed-resource), [winresource](https://crates.io/api/v1/crates/winresource), [winres](https://crates.io/api/v1/crates/winres)).

**Tests:** CI fails if a crate appears in `Cargo.lock` without a row in the table (xtask check).

## Continuous integration

**Feasibility: Reliable** on Azure Pipelines, where the repository lives. GitHub Actions applies only if the user mirrors Candor to GitHub.

**Azure Pipelines facts:** images `windows-2025-vs2026` (`windows-latest` moves to it "in the coming weeks"), `windows-2025`, `windows-2022`; agents run as administrator; fresh VM per job with at least 10 GB free; free tier for private projects: one parallel job, 60 minutes per run, 1,800 minutes a month, for organizations linked to an Azure subscription ([hosted agents](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/hosted?view=azure-devops)). Path filters are repo-relative and case-sensitive; Azure Repos PR validation is a branch policy, not a YAML `pr:` block ([triggers](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/azure-repos-git?view=azure-devops)). `Cache@2` caches expire after seven days unused ([caching](https://learn.microsoft.com/en-us/azure/devops/pipelines/release/caching?view=azure-devops)).

**Design** (`Candor/ci/azure-pipelines.yml`): path filter on `Candor/` so other MPortifolio projects never start it; build-validation policy on `main`; caches keyed on `Candor/Cargo.lock` and `package-lock.json`.

| Job | When | Content |
|---|---|---|
| lint | every PR/push | fmt, clippy, doc gates |
| test | every PR/push | nextest + doc tests, JUnit report (flag unverified) |
| deny | every PR/push | `cargo deny check`, policy-table check |
| gui | PR touching GUI; push | `npm ci`, type check, frontend tests, unsigned `tauri build` |
| elevated | push to main, nightly | VHD-based NTFS/exFAT/FAT32 recovery, raw read, MFT scan; recovery counts as artifact |
| fuzz | nightly, nightly toolchain | Linux agent (`ubuntu-latest`), because cargo-fuzz does not support Windows; each target time-boxed, corpus cached and replayed by the Windows test job. A departure from "CI on Windows", put to you as question 33 |
| coverage | nightly | `cargo llvm-cov`, geiger report |
| compat | weekly, windows-2022 | build + unit tests |
| release | manual, tag | build, sign, installer + zip, SHA-256 list, license report |

Image `windows-2025-vs2026` unless stated; each job under 50 minutes (a margin under the 60-minute free-tier limit; 10 GB disk). Artifacts: test reports, coverage, recovery metrics, installers.

**If mirrored to GitHub:** `windows-latest` = Server 2025, plus `windows-2022` and `windows-11-arm` ([runner images](https://github.com/actions/runner-images)); runners are admin with UAC disabled ([GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)); `Swatinem/rust-cache@v2` caches `~/.cargo` and `./target` ([rust-cache](https://github.com/Swatinem/rust-cache)).

**Admin needs:** hosted agents are admin; the only secret is the signing identity, release job only.

## Distribution, signing and security software

**Feasibility:** installer and portable build **Reliable**; code signing **Partial** (depends on eligibility and budget); avoiding security-software warnings **Partial** (reputation is earned, not guaranteed).

### Installer and portable build

- **NSIS, `installMode: currentUser`**: no admin, installs under `%LOCALAPPDATA%` ([Tauri installer](https://v2.tauri.app/distribute/windows-installer/)). MSI rejected: Tauri builds it with WiX v3, out of community support since 2025-02-06 ([FireGiant](https://www.firegiant.com/blog/2025/2/6/wix-v3-and-wix-v4-are-no-longer-in-community-support/)).
- **WebView2**: default `downloadBootstrapper` downloads the runtime only if missing; `offlineInstaller` adds about 127 MB ([Tauri installer](https://v2.tauri.app/distribute/windows-installer/)). Default chosen; question below.
- **Executables** (one name each, used everywhere): the CLI is `candor.exe` (binary name of the candor-cli crate, so commands read `candor scan`), the GUI is `candor-gui.exe`; both at manifest level `asInvoker`; `candor-elevated.exe` at `requireAdministrator`, so the prompt appears only when the helper starts ([manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)). Each carries the required VERSIONINFO strings (CompanyName, FileDescription, FileVersion, InternalName, OriginalFilename, ProductName, ProductVersion; [VERSIONINFO](https://learn.microsoft.com/en-us/windows/win32/menurc/versioninfo-resource)).
- **Portable zip**: the three executables, licenses and `portable.marker`. With the marker beside the executable, settings, logs, history and quarantine index go to a `data` folder there; otherwise to the user profile. Needs WebView2.
- **Release profile**: `codegen-units = 1`, `lto = true`, `opt-level = "s"`, `strip = true` ([Tauri size](https://v2.tauri.app/concept/size/)); `panic = "unwind"` (the default, decided under "Error handling"). Binary size: measure.

### Code signing options

| Option | Facts | Fit |
|---|---|---|
| Microsoft Artifact Signing (formerly Trusted Signing) | Keys in FIPS 140-3 Level 3 HSMs ([overview](https://learn.microsoft.com/en-us/azure/artifact-signing/overview)); "Starts at $9.99/month" ([SmartScreen doc](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)); Basic 5,000 signatures a month, price not shown ([pricing](https://azure.microsoft.com/en-us/pricing/details/artifact-signing/)); paid Azure subscription; no EV; Azure DevOps task ([FAQ](https://learn.microsoft.com/en-us/azure/artifact-signing/faq)); Public Trust for organizations in listed countries, **individuals only in the US or Canada** ([quickstart](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart)) | Best if eligible |
| OV certificate from a public CA | Since 2023-06-01 the private key must be generated, stored and used in a hardware crypto module; certificates issued from 2026-03-01 last at most 460 days ([CSBR](https://cabforum.org/working-groups/code-signing/requirements/)) | Fallback; needs a token or cloud HSM; signing via Tauri `signCommand` ([Tauri signing](https://v2.tauri.app/distribute/sign/windows/)) |
| EV certificate | "EV certificates no longer bypass SmartScreen" ([SmartScreen doc](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)) | Not worth the premium |
| Microsoft Store | The SmartScreen doc calls Store distribution "the simplest way to avoid SmartScreen warnings"; Store apps are re-signed by Microsoft ([SmartScreen doc](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)) | Considered, not chosen for v1: whether Store policies accept an app with a `requireAdministrator` helper that reads raw volumes is (unverified; check the Store policies before Phase 5). Asked as question 34 |
| Self-signed / unsigned | Same warning as no signature ([SmartScreen doc](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)) | Dev builds only |

Signing: `signtool sign /fd SHA256 /tr <RFC 3161 URL> /td SHA256`, then `signtool verify /pa` ([SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)), on all three executables and the installer. New signed files still start without reputation; it builds with downloads and carries over to versions signed by the same identity; Smart App Control on Windows 11 may block unsigned files ([SmartScreen doc](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)).

### Security software

Risk (no source quantifies it): a program that reads raw disks, lists processes and elevates may match antivirus heuristics. Mitigations: (1) sign everything with one identity; (2) raw-disk and admin code only in the small `candor-elevated`; GUI and CLI never open volumes; (3) no packers, obfuscation or bundled software; full VERSIONINFO; (4) report false positives to the Microsoft Security Intelligence portal, which has a software-developer option ([WDSI](https://www.microsoft.com/en-us/wdsi/filesubmission)), and to other vendors' forms (list in Phase 5); (5) publish SHA-256 hashes, the cargo-about license report and an SBOM ([cargo-cyclonedx](https://crates.io/api/v1/crates/cargo-cyclonedx) 0.5.10, 2026-11-06); (6) reproducible where possible: committed lockfiles, pinned toolchain, `--locked`; byte-identical output (unverified) is checked by building twice in CI.

### Updater decision: excluded

`tauri-plugin-updater` is a separate plugin added explicitly, with signed updates and endpoint URLs ([updater](https://v2.tauri.app/plugin/updater/)). Candor leaves it out: rule 9 keeps everything local, and an update check tells a server the tool is in use. The About page shows the version and the release location; the user checks by hand. Revisit only on explicit request, as an opt-in, off by default.

### Admin needs and tests

Admin: none to install (`currentUser`) or run GUI and CLI; only the helper prompts. Tests (release job, throwaway CI VM): silent install and uninstall (flag unverified); `signtool verify /pa` on every file; VERSIONINFO and manifest levels checked; portable marker switches the data folder; the GUI makes no network request at start-up (firewall rule on the VM).

#### Sources

- https://v2.tauri.app/start/prerequisites/ ; https://v2.tauri.app/distribute/windows-installer/ ; https://v2.tauri.app/security/ ; https://v2.tauri.app/security/csp/ ; https://v2.tauri.app/security/capabilities/ ; https://v2.tauri.app/concept/size/ ; https://v2.tauri.app/plugin/updater/ ; https://v2.tauri.app/distribute/sign/windows/
- https://crates.io/api/v1/crates/<name> for every crate and tool named in this part
- https://raw.githubusercontent.com/tauri-apps/tauri/dev/crates/tauri/Cargo.toml ; https://github.com/emilk/egui ; https://github.com/iced-rs/iced ; https://slint.dev/pricing ; https://docs.rs/crate/i-slint-backend-winit/1.9.2/source/accesskit.rs ; https://dioxuslabs.com/learn/0.7/guides/platforms/desktop/ ; https://github.com/zed-industries/gpui ; https://github.com/freya-rs/freya ; https://github.com/linebender/xilem ; https://github.com/linebender/druid ; https://github.com/microsoft/windows-app-rs ; https://github.com/AccessKit/accesskit
- https://learn.microsoft.com/en-us/microsoft-edge/webview2/ ; https://developer.chrome.com/blog/windows-uia-support-update ; https://tanstack.com/virtual/latest/docs/introduction ; https://vite.dev/guide/
- https://doc.rust-lang.org/rustc/platform-support.html ; https://rust-lang.github.io/rustup/overrides.html ; https://rust-fuzz.github.io/book/cargo-fuzz/setup.html ; https://doc.rust-lang.org/cargo/reference/environment-variables.html ; https://doc.rust-lang.org/cargo/reference/workspaces.html ; https://doc.rust-lang.org/rustdoc/lints.html ; https://doc.rust-lang.org/stable/clippy/lint_configuration.html
- https://embarkstudios.github.io/cargo-deny/checks/index.html ; https://embarkstudios.github.io/cargo-deny/checks/licenses/cfg.html ; https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html
- https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/hosted?view=azure-devops ; https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/azure-repos-git?view=azure-devops ; https://learn.microsoft.com/en-us/azure/devops/pipelines/release/caching?view=azure-devops ; https://github.com/actions/runner-images ; https://docs.github.com/en/actions/reference/runners/github-hosted-runners ; https://github.com/Swatinem/rust-cache
- https://www.firegiant.com/blog/2025/2/6/wix-v3-and-wix-v4-are-no-longer-in-community-support/ ; https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests ; https://learn.microsoft.com/en-us/windows/win32/menurc/versioninfo-resource
- https://learn.microsoft.com/en-us/azure/artifact-signing/overview ; https://learn.microsoft.com/en-us/azure/artifact-signing/faq ; https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart ; https://azure.microsoft.com/en-us/pricing/details/artifact-signing/ ; https://cabforum.org/working-groups/code-signing/requirements/ ; https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation ; https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool ; https://www.microsoft.com/en-us/wdsi/filesubmission

## Build phases

These are the five Stage 2 phases from your specification, refined. Each phase ends with working, tested software, an updated `PROGRESS.md`, a short summary to you, and a stop until you approve the next phase. Sources for every API, crate and tool named here are cited in the capability sections above. If a phase needs to depart from this plan, the build stops, says why, and updates this file after you agree.

Rules for every phase:

- Tests never touch real user data or the system drive. candor-testkit's `Sandbox` refuses any path outside its temp root and any raw read that is not an image file (see "Architecture", Testing strategy).
- Every gate from "Quality gates and dependency policy" stays green: `cargo fmt --check`, clippy with warnings as errors, documentation on every public item, cargo-deny (advisories, licenses, bans, sources), and the dependency table in `docs/DEPENDENCIES.md`.
- Every new crate gets a row in `docs/DEPENDENCIES.md` (version, release date, license, maintenance, unsafe measured with cargo-geiger).
- Fuzz targets run on Linux, because cargo-fuzz does not support Windows ([cargo-fuzz README](https://github.com/rust-fuzz/cargo-fuzz)); the Windows test job replays the committed corpus.
- Every "(unverified)" item that a phase touches is either resolved by a test or written down as a stated limit in `PROGRESS.md`.

> **For a C# developer:** "done" here means `cargo xtask ci` passes locally and the pipeline is green. `cargo test` runs unit tests that live next to the code (in a `#[cfg(test)]` module, roughly an internal test class) and integration tests in each crate's `tests/` folder (roughly a separate test project that sees only the public API).

### Phase 1: Storage analysis (A) and live resources (C), read-only, command line

**Scope**

- Workspace setup: the Cargo workspace with the crates listed in "Architecture" (candor-gui as an empty placeholder only), `rust-toolchain.toml`, `[workspace.lints]` (missing_docs, unwrap_used, expect_used, panic, indexing_slicing, undocumented_unsafe_blocks, broken_intra_doc_links), `clippy.toml` allowing unwrap and expect in tests, `deny.toml` (license allow-list, bans, crates.io only), `#![forbid(unsafe_code)]` in every crate except candor-os-windows and candor-elevated, and an xtask check that candor-core never depends on `windows` or `windows-sys`.
- Shared foundations: the `Limitation` type (what, why, how to enable), typed errors per crate, fakes for every candor-os trait, the testkit `Sandbox` guard and temp-tree builders, Fluent `.ftl` files for all CLI text.
- Measurement harness for Candor's own budgets: criterion benches plus an xtask budget run over a synthetic tree of millions of entries (fake enumerator) and an on-disk testkit tree, recording peak working set and peak commit with `GetProcessMemoryInfo` and CPU time; the Job Object memory and CPU caps; a `--self-cost` mode for the resource sampler. The first measurement sets the budgets; they are written into `PROGRESS.md` and checked by later runs.
- Area A: the directory walker in candor-os-windows behind the `VolumeSource`, `ContentReader` and `PathProbe` traits; the `ScanTree` arena in candor-core; analyses A1 to A6 (space per drive, folder and type; largest items; old files by last-write time; opt-in duplicates by size, partial hash, full hash; empty folders; broken shortcuts without `IShellLink::Resolve`); hard-link, reparse-point and long-path rules; cloud-placeholder guards; the unreadable-path issue list; background priority, cancel and progress.
- Area A10, only if you approve it (question 10): the fast MFT scan through candor-elevated, which sends back metadata only, with the parser in candor-fs-parsers running unelevated. If deferred, it moves to Phase 4, which builds the raw-read path anyway.
- Area C: the `ResourceProbe` trait and its Windows implementation; reconciliation of totals, grouping into applications, the sampler with bounded ring buffers and the Theil-Sen "keeps growing" flag in candor-core; plain-language explanations. No ETW and no admin.
- CLI: `candor scan`, `candor resources` (with `--watch`, `--json`, `--self-cost`), text and JSON output.
- CI skeleton: `Candor/ci/azure-pipelines.yml` (or the GitHub equivalent, question 4) with the lint, test, deny and fuzz jobs, path-filtered to `Candor/`; the elevated job only if A10 is in this phase.

**Deliverables**: the workspace; `candor.exe` (CLI) with `scan` and `resources`; `docs/DEPENDENCIES.md`; the CI pipeline file; the budget report; `PROGRESS.md`.

**Tests it must pass**

- Unit: every analysis and the reconciliation, against fakes.
- Property (proptest): parent size equals the sum of its children; each file key is charged once in any walk order; no cloud-only node is ever read; each process belongs to exactly one group; group sums equal process sums; Theil-Sen invariants (slope sign follows a monotonic series, insensitive to a single outlier).
- Integration on temp trees under `CANDOR_TEST_ROOT`: hard links, a junction, `compact /c` and `compact /exe` files (resolves the WOF allocated-size question), a sparse file, a path over 260 characters, a deny-ACE folder reported as unreadable, valid and broken `.lnk` files, and last-access times unchanged after a scan.
- Integration with testkit child processes: a known memory commit, a CPU burner, a writer of known bytes, a process tree, a steady grower and a sawtooth (the grower is flagged, the sawtooth is not).
- Snapshot (insta): CLI text, JSON output, Limitation messages.
- Fuzz targets: `.lnk` parsing and the GPU counter instance-name parser; MFT record and run-list parsing if A10 is in this phase.
- Image tests (only if A10 is in): MFT scan and directory walk agree on the same NTFS image.
- Budget run: peak memory and CPU recorded against the budgets; the overhead test for the sampler.
- CI jobs: lint, test, deny, fuzz (Linux), and elevated if A10 is in.

**Done when**

- Every gate and CI job above is green, and `size_of::<Node>()` is asserted in a test.
- The `Sandbox` guard test rejects the user profile, `C:\Windows` and `\\.\C:`.
- Reconciliation lines sum exactly to the OS's physical-memory total.
- Budgets are recorded from the first measurement and the self-cost run is within them.
- No admin prompt appears in any default command.
- A manual Task Manager comparison (memory columns) and the WOF allocated-size result are recorded in `PROGRESS.md`.
- Target-folder size and the minimum supported Rust version are measured and recorded.
- `PROGRESS.md` is updated, and you have approved the phase.

**What needs admin or cannot run here**

- Rust and the cargo tools are not installed on this machine; you install rustup first (see "Build environment"), ideally with `CARGO_HOME`, `RUSTUP_HOME` and `CARGO_TARGET_DIR` on D: (question 5).
- The fast MFT scan needs admin: it runs on the CI agent (which runs as administrator) or from an elevated local terminal with `cargo xtask test-elevated`, on testkit images only.
- Fuzzing runs on Linux: the CI fuzz job, or locally in Docker Desktop.
- Cloud-placeholder tests need a sync provider; without one they are skipped with a logged reason and the logic is tested with fakes.
- PDH or GPU counters may be missing on CI agents; those tests skip with a logged reason.

### Phase 2: Cleaning (B) with dry run, quarantine, undo, history and logs (I, J)

**Scope**

- candor-rules: the TOML rule format, the schema generated with schemars, the loader and validator, rule files in `/rules` with a `CHANGELOG`.
- Planning: `CleanupPlan` with risk level (Safe, Review, Advanced), size and reason per item; the dry run; the exclusion list checked at plan time and again at execution; a `ConfirmedPlan` built only from a matching plan hash, so what runs is exactly what you confirmed (rules 2 and 3).
- Safety checks: Restart Manager skips files in use; project markers for build folders; cloud-synced deletion warning (rule 7).
- Removal routes: the Recycle Bin path (`ITransferSource::RecycleItem`), the quarantine store with manifest and write-ahead journal, restore (H.1 undo), purge, and permanent deletion only as a separate choice. The interface states that quarantine on the same disk frees no space until purge (rule 6).
- Advanced items only through the OS: Disk Cleanup handlers, DISM, `Delete-DeliveryOptimizationCache`, `vssadmin`, `powercfg`, run through an OS-command runner (a fake runner in tests) and, where admin is needed, through candor-elevated with the reason shown first. Large system files (hibernation file, page file, restore points) are explained and report-only where the section says so.
- candor-elevated: the one-shot helper with the named-pipe protocol (random name, first instance, current-user DACL, typed operations, policy re-check and file-key match inside the helper).
- Measurement: free space before and after each cleanup (rule 10).
- I and J: tracing JSON logs with daily rotation; the hash-chained audit log with `candor audit verify`; SQLite history with migrations; JSON and Markdown reports with `schema_version`; Limitations recorded in history.
- CLI: `candor clean plan|run`, `candor undo list|show|restore`, `candor quarantine purge`, `candor history`, `candor report`, `candor exclude`.

**Deliverables**: candor-rules and `/rules`; cleaning, quarantine and undo in candor-core; candor-elevated; history, audit and reports; the extended CLI; `PROGRESS.md`.

**Tests it must pass**

- Unit: rule matching, plan building, journal steps, report rendering.
- Property (proptest): no match outside a rule's roots, on an excluded path or through a reparse point; adding an exclusion never adds a match; changing any item changes the plan hash; no sequence of quarantine, restore and purge loses or duplicates an item.
- Golden temp tree per rule: each rule finds exactly its expected items and nothing else.
- Restore round trip on temp trees: hash, times, attributes, alternate data streams and DACL identical after restore.
- Kill tests: the process is killed at each journal step, then resume and roll back both leave a consistent state.
- Audit: `audit verify` catches an edited, deleted or reordered record; an exclusion added after planning skips the item.
- Elevated helper IPC: a wrong pipe client, an unknown operation, an oversized request and a file-key mismatch are all refused.
- Snapshot (insta): plan text, JSON and Markdown reports.
- Schema validation of every rule file in CI; a fuzz target for the rule loader.
- History migration round trip.
- Opt-in VM job only: real DISM and Disk Cleanup runs.
- CI jobs: lint, test, deny, fuzz (adds the rule loader), elevated.

**Done when**

- Every rule passes its golden tree, the property tests pass, and restore is bit-exact for the restorable properties.
- The claim that `IFileOperation::DeleteItem` may delete permanently, and that `RecycleItem` does not, is verified by a test, and the admin need of `powercfg /hibernate` is verified.
- Dry-run output and the executed plan match by hash in every test.
- Every cleanup in history has before and after free-space numbers.
- `PROGRESS.md` is updated, and you have approved the phase.

**What needs admin or cannot run here**

- DISM, system Disk Cleanup handlers, the Delivery Optimization cache, `vssadmin` and probably `powercfg /hibernate` need admin; tests use the fake runner, and real runs happen only in the opt-in VM job.
- Restoring a foreign owner or a SACL needs privileges; tests cover it on the CI agent only.

### Phase 3: Startup, installed software and disk health (D, E, F)

**Scope**

- candor-os traits (names as in "OS abstraction") and Windows implementations: `StartupStore`, `ServiceStore`, `TaskStore`, `InstalledSoftware`, `DriveHealthSource`, `PowerSource` (battery and AC state), `SignatureVerifier` (revocation checks off, result "not checked", so no network call).
- D: startup inventory (Run and RunOnce keys, Startup folders, scheduled tasks, services, browser extensions read-only) with publisher and risk; disable and undo with the previous raw value stored in history and drift detection; unknown StartupApproved values mean no write; boot-time history from the event log through candor-elevated.
- E: installed-software inventory (registry, MSI, AppX) with reported and measured size, install date, UserAssist last use labelled approximate or Unknown; uninstall only through the program's `UninstallString` or `msiexec /x`; the leftover heuristic with Review risk only, routed to the Phase 2 quarantine.
- F: drive type, TRIM state, NVMe health log and temperature, battery health, BitLocker status (report only), free-space samples and trend; maintenance recommendations through Optimize-Volume and `chkdsk /scan` only.
- The restore-point offer before Advanced actions (at most one per 24 hours).
- CLI: `candor startup`, `candor software`, `candor disks`.

**Deliverables**: the new traits, implementations and fakes; D, E and F in candor-core and the CLI; `PROGRESS.md`.

**Tests it must pass**

- Unit: StartupApproved decode and encode on fixtures, uninstall-string parsing, ROT13 for UserAssist, NVMe health-log fields from fixture buffers, trend fit, risk assignment.
- Property (proptest): StartupApproved round trip; undo of any recorded change restores the exact previous bytes; drift is detected; the leftover heuristic never yields Safe and never pre-selects.
- Fuzz targets: StartupApproved, NVMe health log, ATA S.M.A.R.T. table, UserAssist values, browser-extension JSON extraction, BATTERY_INFORMATION buffers.
- Battery, BitLocker, restore point: unit tests on fixture `BATTERY_INFORMATION` buffers (wear = 1 - full-charge / designed, "unknown" on zero or unknown capacity) and on captured `manage-bde -status` output; the restore-point offer uses the fake command runner and asserts it is offered at most once per 24 hours, is skipped and reported when Windows refuses it, and runs before, never after, an Advanced action.
- Integration with fakes: the disable, history and undo flow.
- Real-OS integration on Windows CI: writes only under `HKCU\Software\CandorTest` and the `\CandorTest\` task folder, removed afterwards; disk queries are read-only and "not supported" is a valid result.
- Snapshot (insta): inventory and disk reports.
- CI jobs: lint, test, deny, fuzz (new targets), elevated (boot history, service queries).

**Done when**

- All tests and gates pass and no real user data is touched.
- The manual check that Task Manager shows the state Candor wrote is recorded in `PROGRESS.md` for Windows 10 and Windows 11.
- `candor disks` reports battery health (or "no battery"), BitLocker status (report only) and, before an Advanced action, offers a restore point; the probe results for their admin needs are recorded in `PROGRESS.md`.
- Every "(unverified)" item in D, E and F is resolved or written down as a stated limit.
- `PROGRESS.md` is updated, and you have approved the phase.

**What needs admin or cannot run here**

- Boot-time history, service start-type changes, system tasks and HKLM entries, ATA S.M.A.R.T., reliability counters and `chkdsk` need admin.
- The Windows 10 check needs a Windows 10 VM (question 9); hosted CI images are Windows Server ([Azure hosted agents](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/hosted?view=azure-devops)).
- One NVMe drive here refuses the health query, so local results are partial by nature.

### Phase 4: File recovery (H)

**Scope**

- candor-fs-parsers: Recycle Bin `$I` files (versions 1 and 2), NTFS through the mft crate, exFAT (own parser from the Microsoft specification), FAT32, and carving validators for JPEG, PNG, ZIP, PDF and MP4.
- Windows side: the read-only `BlockSource` served by candor-elevated as aligned block reads over the pipe, so parsers never run as admin; the destination check that refuses the source volume.
- Sources in order: Recycle Bin enumeration and restore; shadow-copy listing and copy-out (if in scope, question 27); deleted file-system entries; deep scan. Image mode for `.img`, `.dd` and attached VHD/VHDX files.
- The limits panel shown before every scan (TRIM, overwritten space, encryption, secure deletion, fragmentation); the result model (condition Intact, PartiallyOverwritten or Unrecoverable, plus structure verification); the confirm-list restore with report and audit entry.
- Undo (H.1) and Recovery (H.2) stay in separate code and CLI verbs: `candor undo ...` from Phase 2 and `candor recover ...` here.
- The fast MFT scan (A10) if it was deferred from Phase 1.

**Deliverables**: the parsers and their fuzz targets; the recovery pipeline and CLI; the image test harness; `target/recovery-metrics.json` from CI; `PROGRESS.md`.

**Tests it must pass**

- Unit and property (proptest) on images that need no admin.
- Fuzz targets for every parser entry point (NTFS boot sector, FILE record, run list; exFAT boot sector, entry set; FAT boot sector, directory entry; `$I`; each carving validator).
- Image-based recovery scenarios S1 to S7 (see section H) on synthetic FAT32 and exFAT images and on Windows-made NTFS, exFAT and FAT32 VHDX images.
- The harness writes measured numbers, not estimates: files found versus deleted, SHA-256 byte-exact matches, names and paths recovered, a confusion matrix of conditions, false positives.
- A CI check that the raw-read module never asks for write access; a test that recovering to the source volume is refused.
- A measurement of block-read throughput over the pipe.
- CI jobs: lint, test, deny, fuzz (all parsers), elevated (VHDX creation, attach and scans), with the metrics file as a build artifact.

**Done when**

- Synthetic S1 and S2 recover 100% byte-exact, and synthetic S5 is 100% Unrecoverable.
- Windows-made image results are at or above the committed baseline, and the numbers are in `PROGRESS.md`.
- Fuzzing finds no crash within its time box.
- The write-access check and the same-volume refusal test pass.
- `PROGRESS.md` is updated, and you have approved the phase.

**What needs admin or cannot run here**

- Creating, formatting and attaching VHDX images, raw volume reads and shadow copies need admin: CI agents, or a local elevated terminal only if you opt in (question 25).
- Whether BitLocker volumes read as plaintext through `\\.\X:` is unverified and needs a test volume.
- Fuzzing runs on Linux only.

### Phase 5: Graphical interface, reports, scheduling, privacy cleaning (G), packaging

**Scope**

- candor-gui with Tauri 2 and Vue 3 (TypeScript), as recommended in "Graphical interface options": a thin layer over candor-core; capabilities per window; a strict CSP with no remote content; a paged tree API for millions of nodes; separate Undo and Recover pages; keyboard navigation, screen-reader names and dark mode following the system theme.
- Reports: an HTML report beside the Phase 2 JSON and Markdown reports, GUI report views, and file-type trends from history.
- Scheduling through Task Scheduler (`ITaskService`) as a standard user: scheduled scans that only report; scheduled cleaning limited to Safe items and off until you enable it (questions 6 and 29).
- G, off by default: each item a separate choice with what will be lost stated first; the browser's own clear-data page as the default route; native removal only of whole files that hold only that data, with the browser closed; secure overwrite offered only on hard disks, with its SSD limits stated.
- Later-but-listed extras from "Features you did not list" that are marked for Phase 5 (for example the opt-in winget update check, if you approve it).
- Packaging: the NSIS installer in current-user mode, the portable zip with `portable.marker`, code signing through the route you choose, VERSIONINFO, SBOM and license report, published SHA-256 hashes. No auto-updater (rule 9).

**Deliverables**: `candor-gui.exe` (GUI), the installer and portable zip from the release job, the signing setup, the license report, `PROGRESS.md`.

**Tests it must pass**

- Unit and component tests for the frontend; a type check.
- A capability and command check: every Tauri command is listed and no window has more than it needs.
- The built `index.html` contains no external URL, and the app makes no network request at start-up.
- Paging through a synthetic tree of millions of nodes stays within the Phase 1 budgets.
- Scheduling: a task is registered and removed from a standard account (this resolves the open Task Scheduler question).
- G: synthetic testkit browser profiles; a running browser blocks the action; `places.sqlite` never matches a whole-file rule; overwrite runs only on a VHDX.
- Snapshot (insta): the HTML report.
- Silent install and uninstall; `signtool verify /pa` on the signed outputs.
- Manual: a Narrator and NVDA pass, recorded in `PROGRESS.md`.
- CI jobs: all earlier jobs plus gui and release.

**Done when**

- A signed installer and portable zip come out of the release job, with hashes and the license report.
- The Tauri and npm dependency trees are measured and recorded in `docs/DEPENDENCIES.md`.
- No updater and no network call at start-up are confirmed by test.
- The screen-reader pass and the standard-account scheduling test are recorded.
- `PROGRESS.md` is updated, and you have approved the phase.

**What needs admin or cannot run here**

- Nothing in the GUI, installer or scheduler needs admin.
- Signing needs the certificate or Artifact Signing account you choose (question 3).
- Screen-reader and Windows 10 checks are manual.

## Features you did not list

| Feature | Decision | Phase | Reason |
|---|---|---|---|
| Available software updates | Include later, opt-in, read-only | 5 | [`winget list --upgrade-available`](https://learn.microsoft.com/en-us/windows/package-manager/winget/list) lists them. It contacts package sources, so it is off by default (rule 9). Candor never installs updates. |
| Windows Update status | Include later, report-only | 5 | API not yet researched (unverified) |
| Battery health | Include now | 3 | [`BATTERY_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/power/battery-information-str) gives DesignedCapacity, FullChargedCapacity (mWh, or relative units) and CycleCount (0 if not supported). Read-only. `powercfg /batteryreport` is the OS alternative (not opened). |
| CPU/board temperature | Exclude | – | `MSAcpi_ThermalZoneTemperature` returned "not supported" here (probed 2026-12-19). No documented general API was found (unverified). |
| NVMe temperature | Include now | 3 | [`StorageDeviceTemperatureProperty`](https://learn.microsoft.com/en-us/windows/win32/fileio/working-with-nvme-devices) and the health log (area F) |
| Driver updating | Exclude | – | Out of scope per spec |
| Antivirus / malware removal | Exclude | – | Out of scope per spec. Startup lists show "not signed" and never say "malicious". |
| Similar-image duplicates (perceptual hash) | Include later | after 5 | Review risk only. Crate not yet chosen (needs its own research). |
| Large mail stores (OST/PST) | Include now as a report | 2 | They appear among the largest files in area A. No delete rule until the facts about OST regeneration are verified (unverified). |
| Windows optional component sizes | Include later, report-only | 5 | Changes only through DISM or Settings (Advanced). Exact tooling unverified. |
| WSL / virtual disk compaction | Include later, guided Advanced | 5 | [WSL VHDs grow automatically](https://learn.microsoft.com/en-us/windows/wsl/disk-space). [`Optimize-VHD`](https://learn.microsoft.com/en-us/powershell/module/hyper-v/optimize-vhd) is in the Hyper-V module and needs the disk detached or attached read-only. Candor shows the size and the command, plus a before/after measurement. |
| Docker Desktop disk image | Include later, report-only | 5 | Shown as a large file. Compaction through Docker's own tools only. Location and commands unverified. |
| Browser profile sizes | Include now | 1–2 | A plain folder measurement in areas A and B |
| File-type trends over time | Include later | 5 | Built from stored scan history (area I) |
| Power plan advice | Exclude | – | No measured benefit shown (rule 10) |
| Memory diagnostics | Include later, pointer only | 5 | Explain and launch Windows Memory Diagnostic. Candor has no RAM test of its own. Launcher name unverified. |
| BitLocker status | Include now, report-only | 3 | It affects recovery (H) and secure deletion (G). [`manage-bde -status`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/manage-bde-status) reports protection and encryption state. Admin need unverified. |
| Restore point before Advanced actions | Include now, offered | 3 | [`Checkpoint-Computer`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/checkpoint-computer?view=powershell-5.1) works only on client Windows, and only once per 24 h. Candor reports when one was skipped. Admin need unverified. |
| Portable mode | Include now | 5 | Settings and history are kept next to the executable when a marker file exists. Design choice. |
| GUI accessibility | Include now | 5 | Keyboard navigation and screen-reader names. Depends on the GUI toolkit chosen (GUI area). |
| Dark mode | Include now | 5 | Follows the system theme |
| Multi-user profiles | Include later | after 5 | Default is the current user. Another user's data needs admin (for example, [AppX for another SID](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.findpackagesforuser)). |

## Risks

Consolidated from the capability sections, with duplicates merged. Likelihood is a word with a one-line reason, never a percentage. Sources for each fact are in the section named in the risk.

| Risk | Likelihood | Impact | Mitigation | Owner phase |
|---|---|---|---|---|
| A cleaning rule matches a folder it should not (for example an unrelated `bin`) | Medium: build-folder names are generic and user trees vary | High: your own data removed | Project markers, exclusions checked at plan time and at execution, golden tree per rule, property tests, Review items never pre-selected, quarantine by default | 2 |
| A crash or power loss in the middle of a cleanup | Low: each step is short, but it can happen | High: an item half moved | Write-ahead journal with resume or roll back; kill tests at every step | 2 |
| Security software flags or blocks raw disk reads (MFT scan, recovery) | Medium: sections A, H and "Distribution, signing and security software" each expect it; reputation cannot be guaranteed | High: adoption and test runs | Raw reads only in the signed, separate candor-elevated helper, only on request; code signing; submission to vendors as false positives; reputation cannot be guaranteed ("Distribution, signing and security software") | 1, 4, 5 |
| You do not qualify for Microsoft's Artifact Signing (Public Trust for individuals only in the US or Canada) | High: eligibility depends on country and status | Medium: cost of an OV certificate on hardware, and SmartScreen warnings until reputation builds | Question 3; OV certificate route described | 5 |
| Candor's own memory budget is exceeded on drives with tens of millions of files | Medium: the per-node formula is arithmetic, not yet measured | Medium: slow or refused scans | Fixed-size node and name interner; budgets from the Phase 1 measurement; folding small files into folders; Job Object cap as safety net; a Limitation instead of a crash | 1 |
| A size query or a third-party filter driver downloads a cloud-only file during a scan | Low: attributes come from enumeration only | High: breaks rule 7 and uses bandwidth | Placeholder data is never opened; cloud-only folders not expanded by default; property test that no cloud node is read | 1 |
| Folder listing updates last-access times when `SetFileTime` is denied | Medium: some folders refuse the handle | Low: metadata only | Reported as an issue per folder; integration test that times stay unchanged where allowed | 1 |
| MFT parsing or run mapping gives wrong sizes or wrong recovered data | Medium: complex, partly undocumented structures | Medium: wrong numbers or damaged recovered files | Fuzzing, image tests where walk and MFT must agree, every action re-checks the path through the normal API, structure verification of recovered files | 1, 4 |
| Undocumented Windows formats change: Task Manager's StartupApproved values, GPU counter instance names, Task Manager's memory columns | Medium: none is documented by Microsoft | Medium for StartupApproved (wrong write), low for the others | Strict parsers; Unknown means no write; VM check on Windows 10 and 11; missing counters reported; Task Manager comparison recorded | 1, 3 |
| "Last access" and "last use" dates mislead (A3, E) | High: updates are often off, and Prefetch and BAM need admin | Medium: wrong "old" or "unused" advice | Last-write time by default and labelled; last use shown as approximate or Unknown; never the only reason for advice | 1, 3 |
| Disk Cleanup profiles change HKLM `StateFlags` and give no dry-run size | High: that is how `/sageset` works | Medium: system setting changed | Save and restore old values; spike calling the handlers directly; admin only, through candor-elevated | 2 |
| Browser storage formats change and break privacy cleaning (G) | High: browsers change schemas between versions | Medium: wrong or failed cleaning | Default to the browser's own clear-data page; whole-file removal only where the file holds just that data | 5 |
| Secure deletion is read as a guarantee | Medium: users expect "shred" to work everywhere | High: false sense of safety | Offered only on hard disks, with SSD limits stated before the choice | 5 |
| Users expect quarantine to free space at once | High: it is the usual expectation | Low | "0 bytes freed until purge" shown in every plan and result (rule 6) | 2 |
| Hard links in quarantine: other links keep the data | Medium: common in developer caches | Low: no space freed | An item is quarantined only if every link is in the plan | 2 |
| Pipe squatting or a confused-deputy attack on the elevated helper | Low: if the design is followed | High: admin action on attacker input | Random pipe name, first-instance flag, current-user DACL, typed operations, policy re-check and file-key match inside the helper, IPC refusal tests | 1 or 2 (first use) |
| A crafted disk or image exploits a parser | Medium: parsers read untrusted bytes | High if it ran as admin | Parsers are pure, forbid unsafe code, are fuzzed, and run unelevated; the helper serves only block reads | 1, 4 |
| BitLocker volumes do not read as plaintext through `\\.\X:` | Medium: unverified | High for scans of encrypted volumes | Test volume in Phase 4; otherwise stated as a limit | 4 |
| FAT32 deletion clears the high cluster word (not documented by Microsoft) | High: section H expects it, and Microsoft does not document either way | Medium: lower FAT32 recall | Contiguous-file assumption stated; measured on Windows-made images | 4 |
| Block reads over the helper pipe are slow | Medium: one extra copy per block | Medium: long deep scans | Measured in Phase 4; larger aligned blocks | 4 |
| Synthetic exFAT deletion images model our own assumptions | Medium: the synthetic images encode our own reading of the specification | Medium: optimistic numbers | Windows-made images are the reference baseline | 4 |
| Task Scheduler refuses registration from a standard account | Low: the security-contexts page allows it, but the schtasks page conflicts | High for automation | Phase 5 test on a standard account; fallback to "run now" with a stated Limitation | 5 |
| CI limits: Azure free tier (one parallel job, 60 minutes per run, 10 GB disk, organization linked to an Azure subscription) | Medium: elevated and fuzz jobs are long | Medium: slow feedback | Path filter, caches, jobs split under 50 minutes, nightly long jobs; GitHub mirror as alternative (question 4) | 1 |
| Tests touch real data or the system drive by mistake | Low: guarded | High | testkit `Sandbox` guard and its test; `CANDOR_TEST_ROOT`; elevated tests on images only | 1 |
| No Windows 10 in CI (hosted images are Windows Server) | High: certain for hosted agents | Medium: Windows 10 regressions found late | Manual Windows 10 VM check before each phase that touches OS behaviour (question 9) | 1, 3, 5 |
| Dependency growth (Tauri and npm trees, bundled SQLite C code) undermines "few crates" | High: certain for the GUI | Low to medium | Contained to candor-gui; cargo-deny bans; trees measured and recorded; SQLite question 31 | 2, 5 |
| Young or slow-moving crates (`lnk` 0.7.0 released one day before this plan, `fluent-bundle` still 0.x) | Medium | Low | Fuzzing of `lnk`; dependency table reviewed each phase; small wrappers so a crate can be replaced | 1, 2 |
| Screen readers behave badly in WebView2 | Medium: unverified | Medium: accessibility | Manual Narrator and NVDA pass in Phase 5 | 5 |
| Signature checks make network calls (rule 9) | Medium: revocation checks go online by default | Low | Revocation turned off, result says "not checked" (exact flags unverified until Phase 3) | 3 |
| Growth flag fires on caches that grow by design | Medium | Low | Wording "keeps growing", never "leak"; thresholds calibrated by measurement | 1 |
| Low disk space on C: (26.8 GB free) for the toolchain and build output | High: Rust target folders grow large | Low if moved | `CARGO_HOME`, `RUSTUP_HOME`, `CARGO_TARGET_DIR` and test roots on D: (question 5) | 1 |
| Scope is large for one developer new to Rust | Medium: five phases, many OS interfaces | Medium: phases run long | Phase gates with working software each time; "For a C# developer" notes; departures from the plan stop for your decision | all |

## Questions for you

Each question says what changes with the answer. Short answers are enough.

**General, build and release**

1. Keep the name "Candor"? Changes crate names, executable names and the installer only; nothing else.
2. Do you accept the GUI recommendation, Tauri 2 with Vue 3 (TypeScript), including the Node/npm toolchain and npm dependencies? If not, the fallback is egui (pure Rust, no npm), with a less familiar UI model for you.
3. Code signing: in which country are you, are you signing as an individual or an organization, and what is the budget? This decides Microsoft Artifact Signing (Public Trust for individuals only in the US or Canada) or an OV certificate with the key on hardware.
4. CI: this repository lives on Azure DevOps. Use Azure Pipelines there (is the organization linked to an Azure subscription?), or may CI run on GitHub Actions for a GitHub mirror of this repository? Changes the pipeline file and the runner images.
5. May Rust (`RUSTUP_HOME`), the cargo home, the build output (`CARGO_TARGET_DIR`) and the test temp trees (`CANDOR_TEST_ROOT`) go on D:? C: has 26.8 GB free; if not, builds share it with the system.
6. Should privacy cleaning (G) and scheduled cleaning of Safe items both ship in Phase 5? If not, Phase 5 ships scheduled scans only, and G moves to a later phase.
7. Do you need an ARM64 build? If yes, CI adds a build-only ARM64 job.
8. WebView2: let the installer download it only if missing (default), or ship the offline installer (about 127 MB larger)?
9. Do you have Windows 10 and Windows 11 VMs for the manual checks (Task Manager state, Windows 10 behaviour)? If not, those checks stay manual on your machine and Windows 10 is untested before release.

**Storage (A)**

10. Should the fast MFT scan (admin, NTFS only, opt-in) be built in Phase 1, or deferred to Phase 4 with the other raw reads? Phase 1 is smaller if deferred.
11. Duplicate detection reads file contents. Is that acceptable as an opt-in, and what default minimum file size do you want?
12. Cloud-only folders: skip them by default, or list their names (this may contact the provider, but never downloads data)?
13. Is "old" meaning last-write time by default acceptable?

**Live resources (C)**

14. Which default memory column: private working set (closest to Task Manager) or commit charge?
15. Should a later phase offer an opt-in elevated ETW trace for network bytes and true disk I/O, or leave them out?
16. How long should live history be kept in memory by default? This sets the ring-buffer size.

**Cleaning and privacy (B, G)**

17. How long should quarantine keep items (proposed 30 days), and should Safe items offer "purge now" in the same confirmation?
18. Should Review items go to the Recycle Bin by default, or to quarantine?
19. Is Docker prune acceptable at all (stopped containers can hold data), or report only?
20. For G, is the browser's own clear-data page acceptable as the default route?
21. Should Candor offer to create a restore point (at most one per 24 hours) before Advanced actions?

**System (D, E, F)**

22. On this machine NTFS has `DisableDeleteNotify = 1`, so Windows sends no TRIM to your SSDs. Was that intentional? Should Candor only report it (current plan) or also offer the OS command to re-enable it?
23. Should Candor change service start types at all (admin, Advanced), or only report on services?
24. Should the opt-in winget update check (it contacts package sources) be included later?

**Recovery (H)**

25. May Phase 4 CI create, format and attach VHDX images on the hosted Windows agent (admin), and may local runs do so only when you opt in?
26. Is committing a few small zstd-compressed fixture images to git acceptable, or should images only be generated in CI?
27. Should shadow-copy access be in the first version, or should it only point you to "Restore previous versions"?
28. Is reading VHD/VHDX through Windows attach (admin) enough for the first version, with no image parser of our own?

**Automation and logs (I, J)**

29. Scheduled cleaning conflicts with rule 2 (confirm each list). Should enabling it count as standing confirmation for the listed Safe rules and roots, with each run's list recorded and shown afterwards? Or should scheduled runs only prepare a plan for you to confirm?
30. Should scheduled scans run only while you are signed in? The alternative is storing a password, which the plan proposes not to do.
31. Is SQLite (C code, bundled) acceptable for history, or do you prefer pure-Rust JSON lines with fewer query features?
32. Is 14 daily log files an acceptable default retention?
33. The spec asks for CI on Windows running every test. cargo-fuzz does not run on Windows ([cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)), so the plan runs fuzzing on a Linux agent and the Windows job only replays the saved corpus. Do you accept this departure, or should fuzzing be dropped to corpus replay on Windows only?
34. Should Candor also be published through the Microsoft Store (re-signed by Microsoft, so no SmartScreen warning) if its policies allow the elevated helper, or only as a signed installer and zip?

## Sources

Sources are cited inline in each section, next to the statement they support.
