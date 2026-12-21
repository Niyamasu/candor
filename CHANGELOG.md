# Changelog

All notable changes to Candor are listed here. No release tag exists yet, so there is only an `[Unreleased]` section (`git tag` lists none).

The rule set has its own history in [rules/CHANGELOG.md](rules/CHANGELOG.md). Release steps are in [docs/RELEASE.md](docs/RELEASE.md).

## [Unreleased]

Source: `git log -- .` in the Candor folder, all commits dated 2026-12-20.

### Added

- Workspace, build tooling, `xtask` gates and the CI pipeline (`ea511e01`).
- `candor-os`: OS abstraction traits (`2535fffd`).
- `candor-fs-parsers`: read-only file system parsers (`3de3def5`).
- `candor-core`: storage, cleaning, startup, recovery, reports, scheduling and privacy (`50881381`).
- `candor-os-windows`: the Windows OS layer (`eb37a297`).
- `candor-elevated`: the one-shot elevated helper (`3c7faa4d`).
- `candor-rules` and the rule files in `rules/`: the cleaning rules engine (`79c9fbdc`).
- `candor-testkit`: test kit with sandbox and OS fakes (`41a85d0b`).
- `i18n/`: Fluent message files (`be51317e`).
- `candor-cli`: the `candor` command-line interface (`4095b46f`).
- `candor-gui`: Tauri + Vue graphical interface (`08ea937f`).
- `fuzz/`: fuzz targets and seed corpus (`c1363587`).
- `docs/PLAN.md`, `PROGRESS.md`, `README.md` and project docs (`a391c84b`).

### Reproducibility and release completeness (2026-12-20, not committed yet)

Added:

- `LICENSE-MIT` and `LICENSE-APACHE` (copyright 2026 Matheus LLima), shipped in the installer
  and the portable zip.
- `ci/tools.toml`: the pinned tool versions (cargo-nextest 0.9.154, cargo-deny 0.22.3,
  cargo-about 0.9.3, cargo-cyclonedx 0.5.10, Node.js 22.22.2, MSVC and Windows SDK 10.0.26100,
  the fuzz nightly, cargo-fuzz and image, NSIS 3.13, WebView2, Docker); `.nvmrc` (22.22.2).
- `scripts/Install-Prerequisites.ps1`: checks a PC against the pins; `-Install` installs what
  needs no administrator rights.
- `scripts/Test-Release.ps1`: read-only checks of a release folder; `-OnThrowawayVm` installs
  and uninstalls on a disposable VM.
- `cargo xtask ci` structural check "ignored sources": fails when `.gitignore` hides a target's
  source file (it hid `crates/candor-testkit/src/bin/`).
- `fuzz/corpus/README.md` and the `config_toml` seeds.
- `toolchain.txt` in every release folder: the versions of the tools that built it (listed in
  `SHA256SUMS.txt`; `scripts/Test-Release.ps1` checks it is present and listed).
- `scripts/Release.ps1 -AllowToolMismatch`: the release now stops when
  `Install-Prerequisites.ps1` (check mode) reports the Rust toolchain or host, Node.js, npm or a
  cargo tool not at its pin; the switch turns that into a warning for a PC that knowingly
  builds with other versions.
- CI `release` job: a read-only `Test-Release.ps1` step on the folder it publishes, before the
  artifact is published.

Changed:

- The NSIS installer now installs `candor.exe` and `candor-elevated.exe` beside
  `candor-gui.exe` (Tauri `bundle.externalBin`, built and signed before the GUI bundle), plus
  `licenses\`; `cargo xtask release` checks the generated `installer.nsi`.
- Release licenses: one cargo-about report per shipped executable and a frontend npm license
  file in `licenses\`; SBOMs only for the shipped packages, plus the frontend's.
- Release builds add `--remap-path-prefix` (no build-PC paths in the executables), and the zip's
  file times come from `SOURCE_DATE_EPOCH` or the HEAD commit.
- `scripts/Release.ps1`: bumps the version in `Cargo.toml`, `Cargo.lock`, the frontend
  `package.json`/`package-lock.json` and this file, runs the gates with `CI=true`, restores the
  files on failure; `-SignTool`; `x.y.z` versions only.
- CI: Windows jobs on `windows-2025-vs2026`, tools from `ci/tools.toml` and `.nvmrc`, releases on
  `candor-v<version>` tags, signing variables passed through when defined (unsigned by default).
- The `cargo xtask` alias runs with `--locked`; `rust-toolchain.toml` lists the target.
- Docs: `docs/RELEASE.md` is the single tools table, with fresh-PC, one-command, single-variant
  and signing sections; `CONTRIBUTING.md` lists the environment variables and the pipeline setup.
- Docs: an administrator recipe for a VHDX test drive on a PC with only `C:` (`diskpart` or the
  Storage cmdlets, re-attach after every restart) in `docs/getting-started.md`, "Run the tests",
  and `docs/RELEASE.md`, step 5.
- `candor.exe` and `candor-elevated.exe` carry VERSIONINFO `LegalCopyright`, the same text as
  the GUI's `tauri.conf.json` copyright.
- `cargo xtask ci` names a missing cargo-nextest or cargo-deny with its exact pinned
  `cargo install --locked --version` command; `.config/nextest.toml` sets `nextest-version`;
  in a CI build the "ignored sources" check fails when git cannot run instead of being skipped.
- `cargo xtask fuzz` installs the pinned cargo-fuzz with the pinned dated nightly.
- `cargo xtask release` no longer leaves the unzipped portable folder in the output folder.
- `scripts/Release.ps1`: `CANDOR_TEST_ROOT` must be on an existing drive and an existing folder;
  when not, it says to attach the VHDX test drive again (`Mount-DiskImage`).
- `scripts/Install-Prerequisites.ps1`: rustup must be 1.28.0 or newer (fix `rustup self update`);
  the winget install is per user (`--scope user`) with no default toolchain and the MSVC host.
- The Node.js pin is enforced by `Release.ps1`, `package.json` `engines`, `.nvmrc` and the CI
  `NodeTool` step, not by an `.npmrc` with `engine-strict` (`.npmrc` is ignored repository-wide).
- `docs/RELEASE.md`: byte-identical output across PCs is not verified; the files expected to
  differ between builds are listed.
