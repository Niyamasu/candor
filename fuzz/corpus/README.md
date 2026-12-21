# Fuzz seed corpus

Each folder `fuzz/corpus/<target>/` holds the seeds of the fuzz target of the same name
(`fuzz/fuzz_targets/<target>.rs`). `cargo xtask fuzz` (cargo-fuzz in a Linux container) and the
CI fuzz job copy them to a temporary folder before each run, so a run never changes the
committed files; a plain `cargo fuzz run <target>` adds its new inputs to the folder itself.

The seeds are compared byte for byte by some tests, so `.gitattributes` marks
`fuzz/corpus/**` as `-text`: git never converts their line endings. Keep it that way when you
add a seed.

## Where each seed comes from

### Written by a test from the parser's fixture builders

These seeds are the same bytes as the unit-test fixtures. A test fails when a committed seed no
longer matches its builder; set the variable to `1` and run that test once to rewrite the seeds
(the only write these tests make, and only into these folders).

| Folder | Builder and check | Rewrite with |
|---|---|---|
| `carve_jpeg`, `carve_mp4`, `carve_pdf`, `carve_png`, `carve_zip` | `crates/candor-fs-parsers/src/carve/tests.rs`, test `seed_corpus_matches_the_fixtures` | `CANDOR_WRITE_CARVE_CORPUS=1` |
| `lnk` | `crates/candor-fs-parsers/src/lnk/tests.rs`, test `seed_corpus_matches_the_fixtures` | `CANDOR_WRITE_LNK_CORPUS=1` |
| `ntfs_boot_sector`, `ntfs_file_record`, `ntfs_runlist` | `crates/candor-fs-parsers/src/ntfs/record.rs`, test `seed_corpora_match_the_fixtures` | `CANDOR_WRITE_NTFS_CORPUS=1` |

The `lnk` seeds are also read by `crates/candor-core/src/storage/analyses/broken_shortcuts/tests.rs`,
and the `carve_*` seeds by `crates/candor-core/tests/p4_recovery_carve.rs`.

### Hand-built, replayed and checked by a test

No writer: the seeds were built by hand from the on-disk format. A test replays every seed and
checks that the golden or sample seed equals the bytes its in-code builder makes.

| Folder | Test |
|---|---|
| `exfat_boot_sector` | `crates/candor-fs-parsers/src/exfat/boot.rs`, `seed_corpus_replays_and_the_golden_seed_matches` |
| `exfat_entry_set` | `crates/candor-fs-parsers/src/exfat/entry_set.rs`, `seed_corpus_replays_and_the_sample_seed_matches` |
| `fat_boot_sector` | `crates/candor-fs-parsers/src/fat/boot.rs`, `seed_corpus_replays_and_the_golden_seed_matches` |
| `fat_dir_entry` | `crates/candor-fs-parsers/src/fat/dir_entry.rs`, `seed_corpus_replays_and_the_sample_seed_matches` |
| `recycle_info` | `crates/candor-fs-parsers/src/recycle.rs`, `seed_corpus_replays_without_panic` (replay only: no seed is compared) |

### Copied from the repository

| Folder | Origin |
|---|---|
| `rule_loader/windows-core.toml` | A byte copy of `rules/windows-core.toml`. Copy the file again when the rule set changes. |
| `rule_loader/minimal.toml` | Hand-written: the smallest rule file (schema and rule-set id only). |
| `rule_loader/every-lint-problem.toml` | Hand-written: a rule file built to trip the rule linter (bad id, version, roots, glob and action). |

### Hand-written, no generator and no test

These seeds were written by hand (or with a hex editor) from the format each parser reads. No
code writes them and no test compares them; edit them by hand. The fuzz target's doc comment
states what it checks.

| Folder | Seeds |
|---|---|
| `ata_smart` | `data_and_thresholds`: 1,024 bytes, an ATA S.M.A.R.T. attribute sector followed by its threshold sector (the target splits the input in two halves). |
| `battery_information` | `lion_85_percent`, `relative_capacity`: 36-byte `BATTERY_INFORMATION` structures (a Li-ion battery whose full charge is 85% of its design capacity, and a lead-acid one that reports relative capacity). |
| `browser_extensions` | `chromium_secure_preferences.json`, `firefox_extensions.json`: trimmed, made-up profile files (test user paths, no real profile data). |
| `command_line` | `msi_i_space`, `msi_x`, `quoted`, `unquoted`, `unterminated`: UTF-16LE `UninstallString` / Run command lines (`msiexec /I`, `msiexec /X`, quoted and unquoted programs, an unterminated quote). |
| `config_toml` | `minimal.toml`: the smallest valid `config.toml` (`schema_version = 1`); `full_schedule.toml`: schema 1 with every `[schedule]` key set (a daily scan and a weekly cleaning). Written from the schema in `crates/candor-core/src/config.rs` and `crates/candor-core/src/schedule.rs`. |
| `gpu_instance` | `bad-luid`, `engine-3d`, `engine-compute`, `engine-max`, `engine-video-codec`, `memory`, `truncated`: UTF-8 PDH GPU counter instance names (`pid_<n>_luid_0x..._0x..._phys_<n>_eng_<n>_engtype_<type>`), valid and malformed. |
| `nvme_health_log` | `health_log`: a 512-byte NVMe SMART / Health Information log page. |
| `startup_approved` | `disabled_03`, `enabled_02`, `enabled_06`, `unknown_01`: 12-byte `StartupApproved` values; the name gives the first byte. |
| `userassist` | `rot13_name`: a UTF-16LE ROT13-encoded value name; `win7_value`: a 72-byte Windows 7 and later UserAssist value. |

## Adding a seed

- Put it in the target's folder; any file name works. Small seeds that reach different code
  paths are worth more than large ones.
- Never commit real user data: build seeds from fixtures or write them by hand.
- When a test builds the same bytes, add the seed to that test's list so it stays checked.
