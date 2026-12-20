# Dependencies

Every third-party crate that a workspace crate depends on directly, reviewed against the rule in
PLAN.md ("Quality gates and dependency policy"): *prefer std, Microsoft's `windows` crates and
well-established crates; every addition is reviewed against this table*. Workspace crates
(`candor-*`, `xtask`) are not listed.

Measured on 2026-12-19. The eight Phase 2 rows (globset, jsonschema, rusqlite, schemars, toml,
tracing, tracing-appender, tracing-subscriber) took version and license from `Cargo.lock` and each
crate's own `Cargo.toml` in the local registry; their last release, maintenance and unsafe counts
were not measured in this session and say "(unverified)" until the refresh below is run.

- **version**: the version in `Cargo.lock` (`cargo metadata --format-version 1 --locked`).
- **license** and **last release**: the crates.io API (`https://crates.io/api/v1/crates/<name>`),
  the `license` of the locked version and the `created_at` date of the newest stable version. In
  every row the locked version is the newest stable one.
- **maintenance**: from the last release date and the owning project: *active* means a release in
  the last 12 months.
- **unsafe**: `cargo geiger` 0.14.0 with `--all-dependencies --output-format Json`, run on
  `crates/candor-cli/Cargo.toml` and `crates/candor-core/Cargo.toml` (absolute manifest paths).
  The first number counts the unsafe items (functions, expressions, impls, traits, methods) in
  code compiled for Candor ("used"); the second counts unsafe items in code of the crate that is
  not compiled for Candor ("unused"). No direct dependency declares `#![forbid(unsafe_code)]`.

| crate | used by | purpose | version | license | last release | maintenance | unsafe (used / unused) | decision |
|---|---|---|---|---|---|---|---|---|
| clap | candor-cli | command-line parsing (derive) | 4.6.10 | MIT OR Apache-2.0 | 2026-11-24 | active (clap-rs) | 0 / 0 | accept |
| crc32fast | candor-fs-parsers | CRC-32 of PNG chunks and ZIP members in the carving validators (Phase 4, part H.2.4) | 1.5.6 | MIT OR Apache-2.0 | 2026-11-24 (PLAN.md crate table) | active (srijs) | (unverified: cargo geiger not run in Phase 4) | accept |
| criterion | candor-core (dev) | benches of the scan and aggregation | 0.8.2 | Apache-2.0 OR MIT | 2026-02-04 | active (criterion-rs) | 0 / 40 | accept, dev only |
| crossbeam-channel | candor-core | bounded channels between the scan walkers and the coordinator | 0.5.17 | MIT OR Apache-2.0 | 2026-09-05 | active (crossbeam-rs) | 514 / 12 | accept |
| ctrlc | candor-cli (Windows) | Ctrl+C cancels a scan or a watch cleanly | 3.5.4 | MIT OR Apache-2.0 | 2026-12-04 | active (Detegr) | 39 / 275 | accept |
| embed-resource | candor-cli (build) | VERSIONINFO and manifest (`asInvoker`, no admin prompt) | 3.0.12 | MIT | 2026-10-06 | active (nabijaczleweli) | 0 / 0 | accept, build only |
| fatfs | candor-testkit | formats synthetic FAT32 test images and deletes files on them (Phase 4 tests; never shipped); default features off (`std`, `alloc` only), so chrono and its unmaintained advisory are not pulled in and entries get the null time provider | 0.3.6 | MIT | 2023-01-17 (PLAN.md crate table) | quiet since 2023 (rafalh) | (unverified: cargo geiger not run in Phase 4) | accept, test images only (testkit is a dev-dependency of every user) |
| fluent-bundle | candor-cli, candor-gui, candor-elevated | Fluent `.ftl` messages for all user text | 0.16.0 | Apache-2.0 OR MIT | 2025-05-22 | slower: no release in 19 months (Project Fluent) | 0 / 0 | accept; re-check each phase |
| globset | candor-core, candor-rules | glob matching of rule `include`/`exclude` patterns (Phase 2) | 0.4.22 | Unlicense OR MIT | (unverified) | (unverified) (BurntSushi, ripgrep project) | (unverified) | accept |
| insta | candor-cli (dev) | snapshot tests of CLI text and JSON | 1.49.0 | Apache-2.0 | 2026-10-03 | active (mitsuhiko) | 0 / 4 | accept, dev only |
| jsonschema | candor-rules; candor-core (dev) | validates every rule file against `rules/schema/rules.schema.json`, and the report JSON against `docs/schemas/` in tests (Phase 2) | 0.66.1 | MIT | (unverified) | (unverified) (Stranger6667) | (unverified) | accept, built with `default-features = false`: no HTTP reference resolving, so no network code; reaches `borrow-or-share` (MIT-0, per-crate exception in `deny.toml`) |
| mft | candor-fs-parsers | parses NTFS FILE records, deleted ones included (Phase 4, part H.2.3; fast MFT scan A10) | 0.11.0 | MIT/Apache-2.0 | 2026-12-05 (PLAN.md crate table) | active (omerbenamram), 21 versions | 0 in the crate itself: `src/lib.rs` declares `#![forbid(unsafe_code)]` (read in the local registry copy); dependencies (unverified) | accept, `default-features = false` (no `mft_dump` binary); needs Rust 1.90, so the workspace `rust-version` is 1.90 |
| proptest | candor-core, candor-fs-parsers (dev) | property tests | 1.12.0 | MIT OR Apache-2.0 | 2026-10-10 | active (proptest-rs) | 0 / 14 | accept, dev only |
| rusqlite | candor-core | the history database with ordered migrations (Phase 2) | 0.44.0 | MIT | (unverified) | (unverified) (rusqlite org) | (unverified) | accept; `bundled` compiles SQLite's C code (public domain) through `libsqlite3-sys` 0.41.0 (MIT): C code in the build, MSVC needed |
| schemars | candor-rules | the JSON Schema of the rule file, generated from the Rust model (Phase 2) | 1.2.3 | MIT | (unverified) | (unverified) (GREsau) | (unverified) | accept |
| serde | candor-cli, candor-core, candor-os | serialization of results for `--json` | 1.0.230 | MIT OR Apache-2.0 | 2026-12-08 | active (serde-rs) | 0 / 5 | accept |
| serde_json | candor-cli, xtask; candor-os (dev) | JSON output; `cargo metadata` parsing in xtask | 1.0.157 | MIT OR Apache-2.0 | 2026-12-07 | active (serde-rs) | 75 / 6 | accept |
| sha2 | candor-core, candor-cli | SHA-256 for the opt-in duplicate finder; the sidecar of `candor recover image` (Phase 4) | 0.11.3 | MIT OR Apache-2.0 | 2026-11-30 | active (RustCrypto) | 20 / 41 | accept |
| tauri | candor-gui | the Phase 5 desktop shell: one window, local content only, IPC to the command handlers; WebView2 through wry | 2.13.1 | Apache-2.0 OR MIT | (unverified) | active (Tauri project; 2.x line) | (unverified: cargo geiger not run in Phase 5) | accept; no plugins, no updater, `createUpdaterArtifacts = false`, strict CSP; its non-Windows dependencies (reqwest, hyper, mio, socket2) are outside the shipped target and `deny.toml` checks only `x86_64-pc-windows-msvc`; `wry` and `webview2-com` admitted only through `wrappers` |
| tauri-build | candor-gui (build) | generates the app manifest, the capability check and VERSIONINFO/icon resources at build time | 2.8.1 | Apache-2.0 OR MIT | (unverified) | active (Tauri project) | (unverified) | accept, build only |
| thiserror | every crate | typed error enums | 2.0.21 | MIT OR Apache-2.0 | 2026-09-23 | active (dtolnay) | 0 / 0 | accept |
| toml | candor-core, candor-rules, candor-testkit | rule files, `exclusions.toml` and golden trees (Phase 2) | 1.2.3 | MIT OR Apache-2.0 | (unverified) | (unverified) (toml-rs) | (unverified) | accept |
| tracing | candor-core | diagnostic log events (part J, Phase 2) | 0.1.45 | MIT | (unverified) | (unverified) (tokio-rs) | (unverified) | accept |
| tracing-appender | candor-core | daily rolling, non-blocking log files with a retention count (Phase 2) | 0.2.6 | MIT | (unverified) | (unverified) (tokio-rs) | (unverified) | accept; its writer runs one background thread |
| tracing-subscriber | candor-core | one JSON object per log line (`json` feature, Phase 2) | 0.3.24 | MIT | (unverified) | (unverified) (tokio-rs) | (unverified) | accept |
| unic-langid | candor-cli, candor-gui, candor-elevated | language identifiers for Fluent | 0.9.6 | MIT OR Apache-2.0 | 2025-05-09 | slower: no release in 19 months (unic-locale) | 0 / 0 | accept; re-check each phase |
| windows | candor-os-windows (Windows) | Win32 bindings (files, processes, PDH, Job Objects; Phase 4 adds the `Win32_Storage_Vss` and `Win32_Storage_Vhd` features for shadow copies and read-only VHD/VHDX attach) | 0.101.0 | MIT OR Apache-2.0 | 2026-11-30 | active (Microsoft) | 47,779 / 1,442,211 | accept, `candor-os-windows` and `candor-elevated` only |

The `windows` counts are FFI declarations and wrappers generated for the whole Win32 surface of
the enabled features; Candor's own unsafe use is limited to `candor-os-windows`, one operation
per block, each with a `// SAFETY:` comment.

`anyhow`, `rayon` and `tempfile` are planned for later phases but no crate uses them yet, so they
were removed from `[workspace.dependencies]` in the Phase 1 fix pass (cargo warned that they were
unused). Each is added back, with a row here, when a crate starts using it.

## Phase 5: the Tauri and npm trees (measured 2026-12-20)

- **Rust, candor-gui**: `cargo tree -p candor-gui -e normal --prefix none --no-dedupe | sort -u` on the
  Windows host gives **294** unique crate versions, **274** distinct crate names (20 crates come
  in two versions; normal dependencies, Windows target). Inverse trees:
  `wry` 0.58.2 is reached only through `tauri-runtime-wry` 2.14.0; `webview2-com` 0.39.1 only
  through `tauri`, `tauri-runtime`, `tauri-runtime-wry` and `wry`. Neither `tauri-plugin-updater`
  nor any HTTP client or socket crate is in the Windows tree; `cargo xtask ci` checks this
  (`check_offline_gui`, metadata filtered to `x86_64-pc-windows-msvc`).
- **Rust, candor-core**: no `tauri`, `tauri-runtime`, `wry` or `webview2-com` (same check).
- **MSRV**: tauri, tauri-build, wry and the tauri runtime crates declare `rust-version = "1.92"`,
  so the workspace `rust-version` is now 1.92 (read from `cargo metadata`; not verified by building
  with a 1.92 toolchain).
- **cargo deny** (`cargo deny check`, cargo-deny 0.22.3): "advisories ok, bans ok, licenses ok,
  sources ok".
- **npm, crates/candor-gui/frontend** (gui-frontend builder, `npm ls`): **132** installed packages
  in the whole tree, **27** in the runtime tree (`--omit=dev`). Direct packages, exact pins in
  `package.json`, `package-lock.json` v3:

| package | kind | version | why |
|---|---|---|---|
| vue | runtime | 3.5.48 | the UI framework the plan names (Vue 3) |
| @tauri-apps/api | runtime | 2.13.0 | `invoke` for the IPC commands; no plugin packages |
| @tanstack/vue-virtual | runtime | 3.14.4 | virtual scrolling of the paged tree (millions of nodes) |
| @tauri-apps/cli | dev | 2.13.1 | builds the installer in the release job |
| vite | dev | 8.4.4 | the bundler (`npm run build`) |
| @vitejs/plugin-vue | dev | 6.1.2 | Vue single-file components in vite |
| typescript | dev | 6.0.3 | strict type checking |
| vue-tsc | dev | 3.4.3 | `npm run typecheck` |
| vitest | dev | 5.1.2 | unit and component tests |
| @vue/test-utils | dev | 2.6.0 | component tests |
| jsdom | dev | 29.1.1 | the DOM for component tests |

`npm audit --audit-level=high` exits 0; it reports 5 moderate advisories, all in the dev-only
`@vue/test-utils` -> `js-beautify` chain (never shipped). Maintenance, license and last-release
columns for the npm packages are (unverified) here.

## How to refresh

1. `cargo metadata --format-version 1 --locked`: direct dependencies of the workspace members
   (skip path dependencies) and their locked versions.
2. For each crate, read only `crate.max_stable_version`, the matching `versions[].created_at` and
   `versions[].license` from `https://crates.io/api/v1/crates/<name>` (at most one request per
   second, with a User-Agent, as crates.io asks).
3. `cargo geiger --manifest-path <absolute path to a crate's Cargo.toml> --all-dependencies
   --output-format Json` for `candor-cli` and `candor-core`; sum `unsafety.used` and
   `unsafety.unused` (`unsafe_` fields) per package.
