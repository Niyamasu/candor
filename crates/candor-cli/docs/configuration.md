# candor configuration

This page names every place the `candor` command reads its settings from: the data folder, the scan profile, the schedule in `config.toml`, the language of messages, and the environment. For the commands themselves see the [command reference](cli.md).

Source paths are relative to `crates/candor-cli/`.

## Environment variables

`candor` defines no environment variable of its own. TODO(verify): no other variable is read (searched `src/` for `env::var` and `var_os`; the only hits are `SystemDrive` and the process environment list below).

| Variable | Used for | Source |
|---|---|---|
| `SystemDrive` | `%SystemDrive%\` is taken as the running Windows volume by recovery | `src/main.rs:770-771` |
| the whole process environment | shown and used to look up programs only | `src/main.rs:635-637` |

`%LOCALAPPDATA%` is not read from the environment: it is asked from Windows as the `LocalAppData` known folder (`src/main.rs:451-453`).

## Data folder

Candor keeps its own files in one data folder. It is chosen in this order (`src/main.rs:448-459`, `src/data_dir.rs:52-84`):

1. The `--data-dir DIR` flag, made absolute without touching the file system (`src/data_dir.rs:43`).
2. `data` beside `candor.exe`, when a file named `portable.marker` sits beside the executable (the portable zip) (`src/data_dir.rs:52-53`, `../candor-core/src/data_location.rs:29-33`).
3. `%LOCALAPPDATA%\Candor` (`src/data_dir.rs:20`, `src/data_dir.rs:44`).

When the marker check fails for a reason other than "not found", the command fails with `CliError::DataLocation` instead of guessing (`src/data_dir.rs:56-59`). Nothing is created until a command writes (`src/data_dir.rs:26`).

Contents (`src/data_dir.rs:4-11`):

| Path in the data folder | What it holds |
|---|---|
| `exclusions.toml` | The exclusion list (`candor exclude`) |
| `history.sqlite` | The history database (`candor history`, `candor report`) |
| `audit\*.jsonl` | The hash-chained audit log (`candor audit verify`) |
| `logs\candor.*.log` | The diagnostic log, daily files |
| `plans\ID.json` | Saved dry-run plans that `clean run` confirms by hash; `ID` must be a plain file name |
| `reports\` | JSON and Markdown reports of each run |
| `profiles\NAME.toml` | Scan profiles (see "Scan profile") (`src/scheduled_scan.rs:1-3`, `:32`) |
| `config.toml` | Settings, including the schedule (see "Schedule in config.toml") (`src/schedule.rs:9`, `../candor-core/src/config.rs:22`) |

## Scan profile

`candor scan --report-only --profile NAME` reads `profiles\NAME.toml` in the data folder (`src/scheduled_scan.rs:1-3`).

| Key | Required | Meaning | Source |
|---|---|---|---|
| `schema_version` | yes | Must be `1` for this build | `src/scheduled_scan.rs:35`, `:45` |
| `target` | yes | A folder or a drive root, for example `D:\` | `src/scheduled_scan.rs:9`, `:47` |
| `top` | no | Rows per list; the default `20` when absent | `src/scheduled_scan.rs:10`, `:50` |

Unknown keys are refused (`deny_unknown_fields`, `src/scheduled_scan.rs:42`). The file may be at most 64 KiB (`src/scheduled_scan.rs:38`). `NAME` is ASCII letters, digits, `-` and `_`, 1 to 64 characters (`../candor-core/src/schedule.rs:33`, `:51`). The profile format is described in the source as interim (`src/scheduled_scan.rs:13-14`).

A run records the JSON and text reports in `reports\` and a `scheduled-scan` history record that `candor report ID` prints (`src/scheduled_scan.rs:3-6`).

## Schedule in `config.toml`

`candor schedule show`, `apply` and `remove` read the `[schedule]` table of `config.toml` in the data folder. It is written by the GUI's Schedule page or by hand (`src/schedule.rs:9-10`). Unknown keys are errors; a missing file gives the defaults (`../candor-core/src/config.rs:1-9`). The schema version of the file is `1` (`../candor-core/src/config.rs:25`).

| Key | Default | Meaning | Source |
|---|---|---|---|
| `schedule.scan.profile` | no scan | Name of the scan profile the scheduled scan reads | `../candor-core/src/schedule.rs:48-52` |
| `schedule.scan.when` | no scan | When the scan runs (see "When values" below) | `../candor-core/src/schedule.rs:48-50` |
| `schedule.clean.enabled` | `false` | Turns scheduled cleaning on | `../candor-core/src/schedule.rs:58-62` |
| `schedule.clean.when` | none; required when enabled | When the cleaning plan is prepared | `../candor-core/src/schedule.rs:63-64` |
| `schedule.clean.rules` | empty; required and Safe-only when enabled | The rule ids the scheduled cleaning plans | `../candor-core/src/schedule.rs:65-67` |

When values (`../candor-os/src/startup.rs:569-585`):

- `kind = "daily"` with `at`: every day at a local time.
- `kind = "weekly"` with `days` and `at`: on the given weekdays, every week.

TODO(verify): the TOML spelling of `at` and `days` (searched `../candor-os/src/startup.rs` for `TimeOfDay` and `WeekdaySet`; only their Rust types were read).

What `schedule apply` registers (`src/schedule.rs:9-14`, `../candor-core/src/schedule.rs:27-30`):

- Task `\Candor\Scheduled scan`: runs `candor scan --report-only --profile NAME`; changes nothing.
- Task `\Candor\Scheduled cleaning`: off by default; runs `candor clean --scheduled --plan-only`, which only prepares a plan for you to confirm with `candor clean run`.
- Both tasks run as the current user with least privilege, and only while that user is signed in (`../candor-os/src/startup.rs:566-567`).
- `schedule remove` deletes both tasks without reading settings, so a broken `config.toml` never blocks removal (`src/schedule.rs:183`).

## Language of messages

All user-facing text comes from Fluent files in `i18n/en-US/`, embedded in the binary at build time, so no data files are needed beside `candor.exe` (`src/i18n.rs:1-3`, `:15`). The only locale is `DEFAULT_LOCALE` = `en-US` (`src/i18n.rs:11-12`), and `main` always builds the `en-US` localizer (`src/main.rs:30`). No flag or environment variable selects another language. TODO(verify): whether another locale is planned (searched `src/i18n.rs`, `src/main.rs`).

If the message files fail to load, the program prints one fixed ASCII line and exits with failure (`src/main.rs:20-22`, `:35-36`).

## JSON output

`--json` reports carry a `schema_version` field; schemas are in `../../docs/schemas/` (`../../i18n/en-US/cli.ftl:11`, `../../docs/PLAN.md:1314`).
