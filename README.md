# Candor

Candor is a read-only disk and memory analysis tool for Windows, written in Rust. It shows
where disk space goes (largest items, old files, opt-in duplicates, empty folders, broken
shortcuts) and how memory, CPU, I/O and GPU are used per application, with every number
explained and every "cannot" reported as a limitation. It never changes anything during
analysis, never downloads cloud-only files, needs no administrator rights for its default
commands and never uses the network.

Cleaning (Phase 2) is careful by construction: a dry-run plan lists every item with its size,
risk (Safe, Review, Advanced) and reason; only that plan, confirmed by its code, runs; files go
to the Recycle Bin or to Candor's quarantine (undo restores them bit-exactly); permanent deletion
is a separate, separately confirmed purge; every run is in the history (with free space before
and after), the hash-chained audit log and a JSON/Markdown report.

**Status:** Phase 1 (storage analysis and live resources) is done; Phase 2 (cleaning, undo,
history, audit and logs) is built and awaiting your approval. See [docs/PLAN.md](docs/PLAN.md)
and [PROGRESS.md](PROGRESS.md).

## Documentation

| Page | Reader's question |
|---|---|
| [docs/getting-started.md](docs/getting-started.md) | How do I set up, build, run and test it? |
| [docs/architecture.md](docs/architecture.md) | Which crate depends on which, and where does data live? |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How do I build, test, lint and send a change? |
| [CHANGELOG.md](CHANGELOG.md) | What changed? |
| [docs/PLAN.md](docs/PLAN.md), [PROGRESS.md](PROGRESS.md) | What is planned, and what is done? |
| [docs/RELEASE.md](docs/RELEASE.md), [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md), [rules/CHANGELOG.md](rules/CHANGELOG.md) | Tools and versions, fresh-PC setup, release and signing; reviewed third-party crates; rule-set history. |

## Build

Requirements: Windows 10 or 11; Visual Studio Build Tools with the MSVC C++ tools and a Windows
11 SDK; the Rust toolchain pinned in `rust-toolchain.toml` (1.100.1, through rustup); Node.js
22.22.2 (`.nvmrc`) and the WebView2 runtime for the GUI; cargo-nextest and cargo-deny for the
gates. The pinned versions and install commands are in [docs/RELEASE.md](docs/RELEASE.md),
"Tools". Check a PC against them (changes nothing; add `-Install` for what needs no
administrator rights):

```text
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Install-Prerequisites.ps1
```

`.cargo/config.toml` puts the build output in `D:/Rust/target/candor`; on a PC without a `D:`
drive, set `CARGO_TARGET_DIR` to another folder first (see
[docs/getting-started.md](docs/getting-started.md), "Build").

```text
cargo build --workspace
cargo xtask ci        # format, lints, structural checks, tests, docs, cargo-deny
cargo xtask fuzz      # fuzz targets in a Linux container (needs Docker)
```

Release (installer, portable zip, licenses, SBOMs, hashes; unsigned unless a signing command is
given): `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Release.ps1 -Version x.y.z`,
or `cargo xtask release --out DIR` alone. Single variants (CLI and helper only, GUI only) and
signing: [docs/RELEASE.md](docs/RELEASE.md).

Quickstart: run the command-line program with `cargo run -p candor-cli -- scan D:\Projects`
(the binary is named `candor`, `crates/candor-cli/Cargo.toml`). Run the graphical program with
`cargo run -p candor-gui` (the binary is `candor-gui`; `crates/candor-gui/build.rs` builds a
fallback page when `frontend/dist` is missing, so build the frontend first for the real
interface). See [docs/getting-started.md](docs/getting-started.md).

Tests that create files need `CANDOR_TEST_ROOT` set to a folder on a drive other than the
system drive (for example `E:\CandorTestRoot`); they refuse to run anywhere else. On a PC with
only `C:`, attach a VHDX as a second drive: the administrator recipe is in
[docs/getting-started.md](docs/getting-started.md), "A test drive on a PC with only `C:`".

## Usage

```text
candor scan D:\Projects [--json] [--top N] [--old-days N] [--duplicates] [--empty-folders]
candor resources [--json] [--watch SECONDS] [--samples N] [--self-cost]

candor clean plan [--rule ID]... [--rules FILE] [--json | --markdown | --html]   # dry run, saved
candor clean run --plan ID --confirm CODE [--item N]... [--dry-run] [--allow-admin] [--html]
candor undo list | show SESSION | restore SESSION [--item N]... [--dry-run]
candor undo recover SESSION --resume | --roll-back           # a session a crash interrupted
candor quarantine purge SESSION [--item N]...                # shows the purge plan and its code
candor quarantine purge SESSION --confirm CODE               # deletes those items permanently
candor history [--kind cleanup|restore|purge|scan] [--json]
candor report ID [--json | --markdown | --html]               # --html: one self-contained page
candor exclude list | add --path P [--exact] | add --rule ID | remove (--path P | --rule ID)
candor audit verify [--json]

candor scan D: --fast --allow-admin                          # whole NTFS volume from its MFT
candor recover limits --image FILE | --volume X:             # what recovery can and cannot do
candor recover recycle-bin [--drive ROOT [--to DIR]] [--json] # list; with --to, save a plan
candor recover scan --image FILE [--deep off|free|whole] [--to DIR] [--json]
candor recover scan --volume X: --allow-admin [--deep ...] [--to DIR]
candor recover image --volume X: --to FILE --allow-admin     # sector copy + FILE.sha256
candor recover restore --plan ID --confirm CODE [--item N]... [--dry-run] [--format text|json|markdown]

candor schedule show | apply [--dry-run] | remove [--dry-run]   # Task Scheduler, current user
candor scan --report-only --profile NAME                     # what the scheduled scan task runs
candor clean --scheduled --plan-only --rule ID...            # what the scheduled-cleaning task runs
candor privacy list                                          # every item off, its loss first
candor privacy open --item ID                                # the browser's own clear-data page
candor privacy plan --item ID... [--json | --markdown | --html]   # whole cookie files, browser closed

candor-gui                                                   # the graphical interface (Tauri 2)
```

- Phase 5: `schedule` reads `[schedule]` in `config.toml` (data folder; the GUI's Schedule page
  writes it). The scheduled scan only reports: it reads `profiles\NAME.toml`
  (`schema_version = 1`, `target = 'D:\'`, optional `top`) and records the JSON and text reports,
  a history record (`candor report ID --html`) and the file-type totals the GUI's trends read.
  Scheduled cleaning is off by default, accepts Safe rules only and only prepares a plan you
  confirm with `clean run`. No schedule command needs administrator rights.
- `privacy`: the browser's own page is the default; `plan` moves only whole cookie files (never
  `places.sqlite`, `History` or `Web Data`) to quarantine, refused while that browser runs and
  re-checked by `clean run`.
- Portable use: with `portable.marker` beside `candor.exe`, the data folder is `data\` beside it;
  `--data-dir` still wins.

- `candor recover` (deleted files, part H.2) and `candor undo` (what Candor itself cleaned)
  never share a verb or state. Every recovery scan prints the limits panel first (TRIM,
  overwritten space, encryption, secure deletion, fragmentation, the file system's own limits).
- Scans are read-only. An image file (`.img`, `.dd`) needs no administrator rights; a raw
  volume, imaging a volume and the fast scan start the elevated helper only with
  `--allow-admin`, after printing the operation and the reason. The helper only serves
  read-only blocks (or MFT metadata); every parser runs unelevated.
- `--to` saves a plan whose destination must be on another volume and disk than the source
  (checked before saving and again before the first write). `restore` writes only the files you
  confirm by the plan code, never overwrites (a collision gets ` (2)`), and writes a JSON and
  Markdown report, audit entries and a `file-recovery` history record. Each file carries its
  condition (Intact, PartiallyOverwritten, Unrecoverable) and its structure check.
- `cargo xtask recovery-metrics` measures recovery on the synthetic images and writes
  `target/recovery-metrics.json`.

- `clean run` runs only the pre-selected items (Review items never are) or the `--item`s you
  name, and only when the plan code matches the saved plan; the exclusion list is checked again
  right before each item.
- Quarantine stays on the same drive, so it frees no space until you purge it; the plan and the
  run say how many bytes are held.
- Items in a cloud-synced folder carry a warning: deleting them also deletes them in the cloud.
- No command asks for administrator rights. A selected Advanced item that needs them (DISM,
  Disk Cleanup handlers) is refused unless you add `--allow-admin`; then the reason is printed
  before the one elevated step.
- Every Phase 2 command takes `--data-dir DIR`; the default is `%LOCALAPPDATA%\Candor`
  (`plans\`, `reports\`, `history.sqlite`, `audit\*.jsonl`, `logs\candor.*.log`,
  `exclusions.toml`).

## Layout

| Path | Contents |
|---|---|
| `crates/candor-core` | All logic (scan model, analyses, cleaning plans, quarantine, history, audit, reports); no UI and no OS calls. |
| `crates/candor-os` | OS-neutral traits and types. |
| `crates/candor-os-windows` | The Windows implementation of those traits. |
| `crates/candor-fs-parsers` | Pure, bounds-checked parsers of on-disk, registry and IOCTL byte formats (fuzzed). |
| `crates/candor-rules` | Cleanup rule schema, loader and validation; the rule data lives in `rules/`. |
| `crates/candor-cli` | The `candor` command-line program. |
| `crates/candor-gui` | The graphical program: Tauri 2 command handlers over `candor-core`, with a Vue 3 frontend in `crates/candor-gui/frontend`. |
| `crates/candor-elevated` | The one-shot elevated helper: one size-limited request over a private named pipe, one operation, exit. |
| `crates/candor-testkit` | Test-only support: sandbox guard, temp-tree builders and in-memory fakes. |
| `i18n/en-US` | All user-facing text (Fluent). |
| `xtask`, `fuzz` | Developer tasks and fuzz targets. |

## License

MIT OR Apache-2.0, at your option: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).
Both files ship in the installer and the portable zip, with the third-party license reports.
