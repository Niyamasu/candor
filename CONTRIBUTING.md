# Contributing to Candor

For a contributor to the Candor workspace: how to build, test and lint, what CI runs, which environment variables the code reads, how to set up the pipeline, and how the license reports are produced. Setup steps are in [docs/getting-started.md](docs/getting-started.md); the tools and their pinned versions are in [docs/RELEASE.md](docs/RELEASE.md), "Tools" (check a PC with `scripts\Install-Prerequisites.ps1`); the crate layout is in [docs/architecture.md](docs/architecture.md). Run every command from the Candor folder.

## Build, test and lint

| Task | Command | Source |
|---|---|---|
| Build | `cargo build --workspace` | `README.md`, "Build" |
| Format check | `cargo fmt --all --check` | `xtask/src/ci.rs:22`; `rustfmt.toml:1-4` (edition 2024, `max_width = 100`) |
| Lint | `cargo clippy --workspace --all-targets --all-features -- ...` | `xtask/src/ci.rs`; CI adds `-D warnings` (`ci/azure-pipelines.yml`, `lint` job) |
| Tests | `cargo nextest run --workspace --all-features` | `xtask/src/ci.rs:83` |
| Doctests | `cargo test --doc --workspace --all-features` | `xtask/src/ci.rs:87` |
| Docs | `cargo doc --workspace --no-deps --all-features` with `RUSTDOCFLAGS=-D warnings` | `xtask/src/ci.rs:102` |
| Dependency policy | `cargo deny check` | `xtask/src/ci.rs:113` |
| All gates | `cargo xtask ci` | `xtask/src/ci.rs:12` |

- Tests that create files need `CANDOR_TEST_ROOT` on a non-system drive; see [docs/getting-started.md](docs/getting-started.md).
- `clippy.toml` allows `unwrap`, `expect`, `panic`, indexing and `dbg!` in tests only (`clippy.toml:1-5`). The workspace denies them elsewhere, along with `missing_docs` and undocumented `unsafe` (`Cargo.toml:51-70`), so every public item needs a doc comment.
- `.config/nextest.toml` serialises the tests that measure child processes, the self-cost tests, the quarantine-kill tests and the named-pipe tests, and sets `nextest-version = "0.9.154"`, so an older cargo-nextest refuses to run (change it together with `ci/tools.toml [cargo-tools]`). A missing cargo-nextest or cargo-deny is named with its exact pinned `cargo install --locked --version` command.
- The structural checks of `cargo xtask ci` are listed in [docs/architecture.md](docs/architecture.md), "Layers". The first one, "ignored sources", fails when `.gitignore` hides the source file of a workspace target (`git check-ignore --no-index`). When git is not available it is skipped on a local run and fails a CI build (`CI=true` or `TF_BUILD`).
- Frontend gate: `npm ci`, `npm run typecheck`, `npm run test`, `npm run build`, `npm run check:dist` and `npm audit --audit-level=high` in `crates/candor-gui/frontend` (`xtask/src/ci.rs:134-139`).
- A new third-party crate needs a row in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md) (`ci/azure-pipelines.yml:3-4`).
- Rule files in `rules/` are checked against the schema printed by `candor-rules` (`lint` job); record rule changes in [rules/CHANGELOG.md](rules/CHANGELOG.md).

### Snapshots

`crates/candor-cli/tests/snapshots` and `crates/candor-core/tests/snapshots` hold the `insta` snapshots (insta 1.49, `Cargo.toml:32`). After an intended output change, rewrite them and review the diff:

```powershell
$env:INSTA_UPDATE = 'always'
cargo nextest run -p candor-cli -p candor-core
Remove-Item Env:INSTA_UPDATE
git diff -- crates/candor-cli/tests/snapshots crates/candor-core/tests/snapshots
```

The phase gates ran with `INSTA_UPDATE=no` (fail on a difference, no `.snap.new` left), which is what to use for a check.

### Fuzz seeds

`fuzz/corpus/README.md` says where every seed folder comes from. Three test modules regenerate their seeds from the builders when asked (the only writes those tests make):

```powershell
$env:CANDOR_WRITE_CARVE_CORPUS = '1'; $env:CANDOR_WRITE_LNK_CORPUS = '1'; $env:CANDOR_WRITE_NTFS_CORPUS = '1'
cargo nextest run -p candor-fs-parsers -E 'test(seed_corpus_matches_the_fixtures) | test(seed_corpora_match_the_fixtures)'
```

Unset the variables afterwards; without them the same tests check that the committed seeds equal the fixtures.

## Environment variables

| Name | Who sets it | When unset | Read by |
|---|---|---|---|
| `CANDOR_TEST_ROOT` | you (session or user); the CI `test`, `elevated` and `vm` jobs; required by `scripts/Release.ps1` | temp-tree tests return early and report ok; `cargo xtask ci` lists them as skipped locally and fails on CI | `crates/candor-testkit/src/sandbox.rs`, `xtask/src/ci.rs` |
| `CI`, `TF_BUILD` | the CI system (`TF_BUILD` by Azure Pipelines); `Release.ps1` sets `CI=true` for the gates | a local run: a missing nextest, cargo-deny or npm and an unset `CANDOR_TEST_ROOT` are listed as skipped instead of failing | `xtask/src/ci.rs` |
| `CARGO_TARGET_DIR` | you on a PC without `D:`; CI (`$(Pipeline.Workspace)/target`) | cargo uses `target-dir` from `.cargo/config.toml` (`D:/Rust/target/candor`) | cargo; `xtask` reads the result through `cargo metadata` |
| `CANDOR_REAL_OS_TESTS=1` | the CI `test` and `elevated` jobs; you for the manual Task Scheduler check | the real-OS tests skip | `crates/candor-os-windows/tests/p3_*_real_os.rs`, `p3_admin_readers.rs`, `p5_schedule_real_os.rs` |
| `CANDOR_VM_TESTS=1` | the CI `elevated` and `vm` jobs | the `#[ignore]` VM tests return early | `crates/candor-os-windows/src/recycle.rs`, `crates/candor-os-windows/tests/p4_raw_read.rs` |
| `CANDOR_VM_SHARE_DIR` | the CI `vm` job (`\\localhost\candor-vm-share`) | the share-deletion VM test skips | `crates/candor-os-windows/src/recycle.rs` |
| `CANDOR_VM_VOLUME`, `CANDOR_VM_VHDX`, `CANDOR_VM_RECYCLED_PATH`, `CANDOR_VM_MFT_VOLUME` | you, by hand on a VM (nothing in `ci/` sets them) | the `#[ignore]` VM tests that read them fail when run | `crates/candor-os-windows/tests/p4_raw_read.rs`, `crates/candor-elevated/src/mft_serve.rs` |
| `CANDOR_ELEVATED_IMAGES=1` | the CI `elevated` job | `cargo xtask images` refuses to run | `xtask/src/images.rs` |
| `CANDOR_RECOVERY_IMAGES` | the CI `elevated` job, after `cargo xtask images` | the recovery harness measures the synthetic images only | `crates/candor-core/tests/p4_recovery_metrics.rs` |
| `CANDOR_METRICS_DIR` | `cargo xtask recovery-metrics` | the recovery harness writes no `recovery-metrics.json` | `crates/candor-core/tests/p4_recovery_metrics.rs`, `xtask/src/ci.rs` |
| `CANDOR_BENCH_ENTRIES` | you | the storage bench uses its default tree size | `crates/candor-core/benches/storage.rs` |
| `CANDOR_WRITE_CARVE_CORPUS`, `CANDOR_WRITE_LNK_CORPUS`, `CANDOR_WRITE_NTFS_CORPUS` (`=1`) | you, to regenerate seeds (above) | the tests compare the seeds with the fixtures | `crates/candor-fs-parsers/src/carve/tests.rs`, `lnk/tests.rs`, `ntfs/record.rs` |
| `CANDOR_SIGN_COMMAND` | you, `Release.ps1 -SignCommand`, or the CI `release` job from a secret pipeline variable | the release is built unsigned | `xtask/src/release.rs` |
| `CANDOR_SIGNTOOL` | you, `Release.ps1 -SignTool`, or the CI `release` job | `signtool` from the PATH | `xtask/src/release.rs` |
| `SOURCE_DATE_EPOCH` | you or a build system (whole seconds since 1970) | the portable folder's file times come from the HEAD commit; without git the build times stay and the run says so | `xtask/src/release.rs` |
| `INSTA_UPDATE` | you (snapshots, above) | insta's default | the `insta` crate |
| `FUZZ_SECONDS`, `RUN_VM_JOB` | pipeline variables in `ci/azure-pipelines.yml` (120 and `false`) | not read outside CI | `ci/azure-pipelines.yml` |

Set by the code itself, never by hand: `CANDOR_TEST_CHILD`, `CANDOR_TEST_PIPE_NAME`, `CANDOR_JOB_LIMITS_CHILD`, `CANDOR_COMMAND_RUNNER_SLEEPER`, `CANDOR_QUARANTINE_KILL_DIR` and `CANDOR_QUARANTINE_KILL_STEP` (tests that start their own child processes), and `TAURI_SKIP_SIDECAR_SIGNATURE_CHECK` (`cargo xtask release` when signing). The GUI reads only `LOCALAPPDATA` ([crates/candor-gui/docs/getting-started.md](crates/candor-gui/docs/getting-started.md)).

## Continuous integration

`ci/azure-pipelines.yml` is the Azure Pipelines definition. It runs on every push and pull request that changes `Candor/**`, on a pushed tag `candor-v*`, and nightly at 03:00 on `main` (`schedules`, cron times are UTC). Tool versions come from `rust-toolchain.toml`, `.nvmrc` and `ci/tools.toml`; every Windows job runs on `windows-2025-vs2026` and installs its cargo tools with `scripts\Install-Prerequisites.ps1 -Only <tools> -Install -Yes`. Jobs:

- `lint`: format, structural checks, clippy `-D warnings`, rustdoc and rule-schema validation.
- `test`: `cargo xtask ci`, real-OS integration tests, `cargo xtask budget` (artifact `budget-report`) and `cargo xtask recovery-metrics` (artifact `recovery-metrics`).
- `deny`: `cargo deny check`.
- `gui`: the frontend gate, candor-gui clippy and tests against the built frontend, the offline cargo-tree check and an unsigned `tauri build` of the NSIS installer.
- `release`: after `lint`, `test`, `deny` and `gui`, on a manual run or a `candor-v*` tag only: `cargo xtask release`, signed when `CANDOR_SIGN_COMMAND` is defined, then the read-only `scripts\Test-Release.ps1 -ReleaseDir` on the same folder (`-RequireSigned` when signed); the artifact `candor-release` is published only when both pass. The job restores no build-output cache. On a tag, its first step fails unless the tag is `candor-v<[workspace.package] version>`.
- `elevated`: on pushes to `main` and nightly, tests that need an administrator token, `cargo xtask images` and the recovery measurements (artifact `recovery-metrics-elevated`).
- `vm`: manual opt-in with `RUN_VM_JOB=true`, on a disposable machine only.
- `fuzz`: each target in `fuzz/fuzz_targets` on Linux, with the nightly, cargo-fuzz and image from `ci/tools.toml [fuzz]` (artifact `fuzz-artifacts` on a crash).

No run of this pipeline is recorded yet: after the first green run, record its run id and date in `PROGRESS.md`.

## Set up the Azure pipeline

1. In the Azure DevOps project, choose **Pipelines > New pipeline**, pick where the repository is hosted and the repository that holds the `Candor` folder, then **Existing Azure Pipelines YAML file** with the path `/Candor/ci/azure-pipelines.yml`. Save it without running.
2. Make sure the organization has a Microsoft-hosted parallel job: **Organization settings > Parallel jobs**. A new private project has none until Microsoft grants the free one (request form: https://aka.ms/azpipelines-parallelism-request) or one is bought; until then runs wait in the queue (PLAN.md question 4).
3. Optional variables (**Edit > Variables**), only for a signed release: `CANDOR_SIGN_COMMAND` as a secret (the command from [docs/RELEASE.md](docs/RELEASE.md), "Signing", naming signtool by its full path) and `CANDOR_SIGNTOOL`. Without them the release is unsigned, the default. A hardware-token certificate needs a self-hosted agent; Microsoft Artifact Signing also needs the Azure sign-in of its dlib to reach the job, which the YAML does not pass yet.
4. The `vm` job: `RUN_VM_JOB` is set in the YAML `variables` block (`false`). Microsoft's documentation says a variable from that block cannot be overridden when queuing a run, so the Run dialog may not turn the job on (not tried on this pipeline); run it on a branch whose YAML sets it to `true`, on a disposable agent pool.
5. Queue a release: push the tag `candor-v<version>` that equals `[workspace.package] version` (after `scripts\Release.ps1` and its commit), or choose **Run pipeline** by hand. Download the artifact `candor-release` from the run; it expires with the pipeline's retention. How a tag push interacts with the `paths` filter was not tried (unverified).

## License tooling

- `LICENSE-MIT` and `LICENSE-APACHE` hold Candor's own license (`MIT OR Apache-2.0`, `Cargo.toml`); `cargo xtask release` requires both and ships them in the installer and the zip.
- `deny.toml` holds the allowed licenses, advisories policy and per-crate exceptions, each with a dated reason (`deny.toml:15-39`).
- `about.toml` and `about.hbs` drive `cargo-about`; `cargo xtask release` writes one `THIRD-PARTY-LICENSES-<package>.html` per shipped package and `THIRD-PARTY-LICENSES-frontend.txt` for the frontend's production npm packages, all in `licenses\`. Keep `accepted` in `about.toml` equal to `[licenses].allow` in `deny.toml` (`about.toml:4-5`).
- The release process is in [docs/RELEASE.md](docs/RELEASE.md).

## Documentation refresh

After a code change, refresh the affected pages (README, `docs/`, [CHANGELOG.md](CHANGELOG.md)) with the `m1-project-docs-from-code` skill in refresh mode, so each fact keeps a source.
