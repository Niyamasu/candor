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
