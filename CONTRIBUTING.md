# Contributing to Candor

For a contributor to the Candor workspace: how to build, test and lint, what CI runs, and how the license reports are produced. Setup steps are in [docs/getting-started.md](docs/getting-started.md); the crate layout is in [docs/architecture.md](docs/architecture.md). Run every command from the Candor folder.

## Build, test and lint

| Task | Command | Source |
|---|---|---|
| Build | `cargo build --workspace` | `README.md`, "Build" |
| Format check | `cargo fmt --all --check` | `xtask/src/ci.rs:20`; `rustfmt.toml:1-4` (edition 2024, `max_width = 100`) |
| Lint | `cargo clippy --workspace --all-targets --all-features -- ...` | `xtask/src/ci.rs:55-61`; CI adds `-D warnings` (`ci/azure-pipelines.yml:122`) |
| Tests | `cargo nextest run --workspace --all-features` | `xtask/src/ci.rs:77` |
| Doctests | `cargo test --doc --workspace --all-features` | `xtask/src/ci.rs:80-83` |
| Docs | `cargo doc --workspace --no-deps --all-features` with `RUSTDOCFLAGS=-D warnings` | `xtask/src/ci.rs:95-98` |
| Dependency policy | `cargo deny check` | `xtask/src/ci.rs:107` |
| All gates | `cargo xtask ci` | `xtask/src/ci.rs:12-31` |

- Tests that create files need `CANDOR_TEST_ROOT` on a non-system drive; see [docs/getting-started.md](docs/getting-started.md).
- `clippy.toml` allows `unwrap`, `expect`, `panic`, indexing and `dbg!` in tests only (`clippy.toml:1-5`). The workspace denies them elsewhere, along with `missing_docs` and undocumented `unsafe` (`Cargo.toml:51-70`), so every public item needs a doc comment.
- `.config/nextest.toml` serialises the tests that measure child processes, the quarantine-kill tests and the named-pipe tests.
- The structural checks of `cargo xtask ci` are listed in [docs/architecture.md](docs/architecture.md), "Layers".
- Frontend gate: `npm ci`, `npm run typecheck`, `npm run test`, `npm run build`, `npm run check:dist` and `npm audit --audit-level=high` in `crates/candor-gui/frontend` (`xtask/src/ci.rs:127-133`).
- A new third-party crate needs a row in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md) (`ci/azure-pipelines.yml:3-4`).
- Rule files in `rules/` are checked against the schema printed by `candor-rules` (`ci/azure-pipelines.yml:133-138`); record rule changes in [rules/CHANGELOG.md](rules/CHANGELOG.md).

## Continuous integration

`ci/azure-pipelines.yml` is the Azure Pipelines definition. It runs on every push and pull request that changes `Candor/**` (`ci/azure-pipelines.yml:38-49`). Jobs, from the header comment (`ci/azure-pipelines.yml:1-33`):

- `lint`: format, structural checks, clippy, rustdoc and rule-schema validation.
- `test`: `cargo xtask ci`, real-OS integration tests, `cargo xtask budget` and `cargo xtask recovery-metrics`.
- `deny`: `cargo deny check`.
- `fuzz`: each target in `fuzz/fuzz_targets`, on Linux.
- `elevated`: on pushes to `main` and nightly, tests that need an administrator token.
- `vm`: manual opt-in with `RUN_VM_JOB=true`, on a disposable machine only.

The pipeline uses no secrets, service connections or variable groups (`ci/azure-pipelines.yml:34-35`).

## License tooling

- `deny.toml` holds the allowed licenses, advisories policy and per-crate exceptions, each with a dated reason (`deny.toml:15-39`).
- `about.toml` and `about.hbs` drive `cargo-about`; `cargo xtask release` writes `THIRD-PARTY-LICENSES.html` from them (`about.toml:1-2`). Keep `accepted` in `about.toml` equal to `[licenses].allow` in `deny.toml` (`about.toml:4-5`).
- The release process is in [docs/RELEASE.md](docs/RELEASE.md).

## Documentation refresh

After a code change, refresh the affected pages (README, `docs/`, [CHANGELOG.md](CHANGELOG.md)) with the `m1-project-docs-from-code` skill in refresh mode, so each fact keeps a source.
