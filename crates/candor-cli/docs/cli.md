# candor command reference

This page lists every command, subcommand, positional argument and flag of the `candor` binary, for people who run it from a shell. For an overview see [README](../README.md); for the data folder, scan profiles and scheduling see [configuration](configuration.md).

All paths in the Source column are relative to `crates/candor-cli/`. Help text comes from `../../i18n/en-US/cli.ftl`. The command tree is built by `command()` (`src/args.rs:143`) with `subcommand_required(true)` and `arg_required_else_help(true)`, so `candor` alone prints help (`src/args.rs:148-149`).

Placeholders used below:

- `PATH`, `DIR`, `FILE`: a file-system path.
- `DRIVE`, `ROOT`, `X:`: a drive such as `D:` or a drive root such as `D:\`.
- `N`: a positive whole number.
- `ID`, `SESSION`, `HASH`, `CODE`, `NAME`: identifiers printed by earlier commands (see each entry).

## Global behavior

| Fact | Source |
|---|---|
| Binary name `candor`, version from the crate version (`--version`) | `Cargo.toml:15-17`, `src/args.rs:144-145` |
| Exit code `0` on success; clap prints help and version with `0` and usage errors with `2` | `src/main.rs:41-42` |
| Exit code `1` when a care, system or recover command finished with failed items or audit problems | `src/main.rs:422`, `src/main.rs:574`, `src/main.rs:693` |
| Exit code `130` after Ctrl+C stopped a command; a partial scan prints what it found, marked partial | `src/main.rs:26-27`, `../../i18n/en-US/cli.ftl:7` |
| Runs only on Windows (`cli-unsupported-os`) | `../../i18n/en-US/cli.ftl:28` |
| A scan target that is a drive letter and colon (`C:`) means the drive root `C:\` | `src/args.rs:364-365` |
| Text is the default output; each command that has `--json`, `--markdown` or `--html` writes that format instead | `src/args.rs:351-360` |
| No command asks for administrator rights unless `--allow-admin` is given to that one command | `../../i18n/en-US/cli.ftl:6`, `src/care_args.rs:22-24` |

## scan

`candor scan PATH|DRIVE [flags]`: finds what takes space under a folder or drive, largest first. Read-only (`src/args.rs:160-221`, help `cli-scan-about`).

| Argument or flag | Default | Effect | Source |
|---|---|---|---|
| `PATH|DRIVE` (positional) | none; required unless `--report-only` | The folder or drive to scan | `src/args.rs:163-169` |
| `--json` | off (text) | JSON report with a `schema_version` field | `src/args.rs:170`, `src/args.rs:246-248` |
| `--top N` | `20` (`DEFAULT_TOP`) | Rows per list; accepted range `1` to `10000` | `src/args.rs:28-30`, `src/args.rs:171-177` |
| `--old-days N` | off | Also lists files last written at least `N` days ago; range `1` to `36500` | `src/args.rs:31-32`, `src/args.rs:178-184` |
| `--duplicates` | off | Also searches for duplicate files (reads file content; cloud-only files are never read) | `src/args.rs:185` |
| `--min-dup-size BYTES` | `DEFAULT_MIN_SIZE`, 1 MiB | Smallest file size compared for duplicates; needs `--duplicates`; must be at least `1` | `src/args.rs:186-193`, `src/args.rs:492-504` |
| `--empty-folders` | off | Also lists empty folders | `src/args.rs:194` |
| `--broken-shortcuts` | off | Also checks `.lnk` shortcuts for missing targets (network targets are never checked) | `src/args.rs:195-198` |
| `--fast` | off | Builds the tree from the volume's master file table (NTFS drive root only), labelled "snapshot"; needs `--allow-admin` | `src/args.rs:199`, `src/args.rs:91-93` |
| `--allow-admin` | off | Lets Candor ask for administrator rights once, only to read the master file table; needs `--fast` | `src/args.rs:200` |
| `--report-only` | off | Runs as the scheduled scan: reads the profile's target, records reports and history, prints nothing else; needs `--profile`; conflicts with the positional target, `--fast` and `--json` | `src/args.rs:201-205` |
| `--profile NAME` | none | The scan profile file `profiles\NAME.toml` in the data folder; needs `--report-only` | `src/args.rs:206-212` |
| `--data-dir DIR` | see [configuration](configuration.md) | The data folder for the scheduled scan; needs `--report-only` | `src/args.rs:213-220` |

## resources

`candor resources [flags]`: shows where memory goes and which applications use it (`src/args.rs:224-243`, help `cli-resources-about`).

| Flag | Default | Effect | Source |
|---|---|---|---|
| `--json` | off | JSON instead of text | `src/args.rs:227` |
| `--watch SECONDS` | off | Prints a report every `SECONDS` seconds until Ctrl+C; range `1` to `3600` | `src/args.rs:34`, `src/args.rs:228-234` |
| `--samples N` | `2` without `--watch` (so CPU use is known) | How many samples to take; range `1` to `100000` | `src/args.rs:36`, `src/args.rs:235-241`, `../../i18n/en-US/cli.ftl:19` |
| `--self-cost` | off | Also reports Candor's own memory and CPU cost | `src/args.rs:242` |

## clean

Cleaning is two steps: `clean plan` prepares a dry-run plan and prints its plan code; `clean run` runs exactly that plan when given the code (`src/care_args.rs:337-366`).

| Command | Effect | Source |
|---|---|---|
| `clean plan` | Builds a plan from the rules and shows it with its plan code. Changes nothing | `src/care_args.rs:338`, `../../i18n/en-US/cli.ftl:139` |
| `clean run` | Runs a saved plan, confirmed by the plan code | `src/care_args.rs:339-355`, `../../i18n/en-US/cli.ftl:140` |
| `clean --scheduled --plan-only` | The form the scheduled-cleaning task runs: only Safe rules you listed, only a plan | `src/care_args.rs:356-361`, `../../i18n/en-US/cli.ftl:512-513` |

| Flag | Applies to | Default | Effect | Source |
|---|---|---|---|---|
| `--rules FILE` | `clean plan`, `clean --scheduled` | the built-in rules | A rule file to use instead of the built-in rules | `src/care_args.rs:369-377` |
| `--rule ID` (repeatable) | `clean plan`, `clean --scheduled` | all rules | Only use this rule | `src/care_args.rs:378-384` |
| `--json`, `--markdown`, `--html` | `clean plan`, `clean run` | text | Report format; at most one (`--json` conflicts with the other two, `--markdown` with `--html`). `--html` is one self-contained page with no script | `src/care_args.rs:559-565` |
| `--scheduled` | `clean` | off | Run as the scheduled-cleaning task; requires `--plan-only` | `src/care_args.rs:360` |
| `--plan-only` | `clean` | off | Prepare the plan and stop; requires `--scheduled` | `src/care_args.rs:361` |
| `--plan ID` | `clean run` | required | The saved plan's id, as `clean plan` printed it | `src/care_args.rs:340-346` |
| `--confirm HASH` | `clean run` | required | The plan code `clean plan` printed; the run is refused when the plan changed | `src/care_args.rs:347-353` |
| `--item N` (repeatable) | `clean run` | the pre-selected items | Only this item; Review items are never pre-selected | `src/care_args.rs:354`, `src/care_args.rs:539-547` |
| `--dry-run` | `clean run` | off | Shows what would be done and changes nothing | `src/care_args.rs:355` |
| `--allow-admin` | `clean run` | off | Lets a selected item that needs administrator rights start the elevated helper, after its reason is shown | `src/care_args.rs:356` |

## undo and quarantine

`undo` puts back files Candor moved to its quarantine (`src/care_args.rs:388-411`). Each runnable subcommand takes `--data-dir DIR` (see [`--data-dir`](#--data-dir)).

| Command | Effect | Source |
|---|---|---|
| `undo list [--volume ROOT]...` | Lists the quarantine sessions | `src/care_args.rs:389` |
| `undo show SESSION [--volume ROOT]...` | Shows the items of one session | `src/care_args.rs:390` |
| `undo restore SESSION [--item N]... [--volume ROOT]... [--dry-run]` | Restores items to where they were; `--dry-run` changes nothing | `src/care_args.rs:391-393` |
| `undo recover SESSION (--resume \| --roll-back) [--volume ROOT]...` | Finishes (`--resume`) or reverses (`--roll-back`) a session a crash left unfinished; exactly one of the two is required | `src/care_args.rs:394-404` |
| `quarantine purge SESSION [--item N]... [--volume ROOT]... [--confirm HASH]` | Deletes quarantined items permanently. Without `--confirm` it only shows the purge plan and its purge code | `src/care_args.rs:413-425`, `../../i18n/en-US/cli.ftl:147` |

- `SESSION`: the quarantine session id, as `undo list` shows it (`../../i18n/en-US/cli.ftl:168`).
- `--volume ROOT` (repeatable): also looks on this drive, for example `D:\` (`src/care_args.rs:549-557`).
- `--item N` (repeatable): only this item; all stored items when absent (`src/care_args.rs:539-547`).
- `--confirm HASH` on `quarantine purge`: the purge code printed by the same command without `--confirm`; only then are items deleted (`../../i18n/en-US/cli.ftl:169`).

## history, report, exclude, audit

| Command | Arguments and flags | Effect | Source |
|---|---|---|---|
| `history` | `--kind KIND`, `--json` | Lists past scans, cleanups, restores and purges with free space before and after. `KIND` is one of `scan`, `scheduled-scan`, `cleanup`, `restore`, `purge`, `recovery`; all kinds when absent | `src/care_args.rs:427-438`, `src/care_args.rs:77-84` |
| `report ID` | `ID` positional, whole number at least `1`; `--json`, `--markdown`, `--html` (at most one) | Prints the saved report of a history record; `ID` is the id `candor history` shows | `src/care_args.rs:440-451` |
| `exclude list` | none | Shows the exclusion list | `src/care_args.rs:453-456` |
| `exclude add` | exactly one of `--path PATH` or `--rule ID`; `--exact` (needs `--path`) | Adds a path (and its subtree unless `--exact`) or a rule id (for example `browser.chrome.cache`) to the exclusion list | `src/care_args.rs:457-461`, `src/care_args.rs:516-537` |
| `exclude remove` | exactly one of `--path PATH` or `--rule ID` | Removes a path or rule entry | `src/care_args.rs:462-466` |
| `audit verify` | `--json` | Recomputes the audit log's hash chain; an edited, deleted or reordered record is reported | `src/care_args.rs:471-478`, `../../i18n/en-US/cli.ftl:155` |

## startup, software, disks

These three are "areas": run alone they list (read only); they also take subcommands. Every runnable command here takes `--data-dir DIR` and `--json` (`src/system_args.rs:224-267`, `src/system_args.rs:311-322`).

| Command | Flags | Effect | Source |
|---|---|---|---|
| `startup` | `--boot-history`, `--allow-admin` (needs `--boot-history`) | Lists startup items (Run keys, Startup folders, scheduled tasks, services, browser extensions) with publisher, state and risk. `--boot-history` also reads the boot-time history from the event log (needs administrator rights) | `src/system_args.rs:224-247`, `../../i18n/en-US/cli.ftl:265`, `:279-280` |
| `startup plan` | `--disable` or `--enable` (exactly one), `--id ID` (required, repeatable) | Plans disabling or enabling startup items. A dry run | `src/system_args.rs:225-233` |
| `startup undo` | `--change N` (repeatable, at least `1`) | Plans undoing applied startup changes; all applied changes when absent | `src/system_args.rs:234-241`, `../../i18n/en-US/cli.ftl:278` |
| `software` | none | Lists installed programs with reported and measured size, install date and last use | `src/system_args.rs:250-261` |
| `software plan` | `--id ID` (required, repeatable) | Plans uninstalling programs through their own uninstaller or `msiexec /x`. Starts nothing | `src/system_args.rs:251-252` |
| `software leftovers` | none | Finds folders no installed program claims, as a plan of Review items; run it with `candor clean run` | `src/system_args.rs:253` |
| `disks` | none | Reports drive type, TRIM, NVMe health and temperature, battery health, BitLocker status and the free-space trend | `src/system_args.rs:263-268` |
| `disks plan` | none | Plans disk maintenance with Windows tools only (`Optimize-Volume`, `chkdsk /scan`) | `src/system_args.rs:264` |
| `startup run`, `software run`, `disks run` | see the flags that follow | Runs a saved plan exactly as confirmed by its plan code | `src/system_args.rs:277-309` |

Flags of the three `run` commands (`src/system_args.rs:277-309`):

- `--plan ID` (required): the saved plan id.
- `--confirm CODE` (required): the plan code.
- `--item N` (repeatable): only this item.
- `--dry-run`: shows what would be done and changes nothing.
- `--allow-admin`: lets Candor ask for administrator rights, only for the selected steps that need them.
- `--restore-point`: creates a restore point before the Advanced items (when the plan offers one).
- `--no-restore-point`: no restore point; the Advanced items still run. Conflicts with `--restore-point`.

## recover

`recover` restores files deleted by other means; it is separate from `undo`, which restores what Candor itself cleaned (`src/recover_args.rs:164-174`, `../../i18n/en-US/cli.ftl:462`). Every subcommand takes `--data-dir DIR` (`src/recover_args.rs:302-313`).

| Command | Arguments and flags | Effect | Source |
|---|---|---|---|
| `recover limits` | exactly one of `--image FILE` or `--volume X:` | Shows what recovery can and cannot do for a source, without scanning | `src/recover_args.rs:183-188`, `src/recover_args.rs:278-299` |
| `recover recycle-bin` | `--drive ROOT`, `--to DIR` (needs `--drive`) | Lists the Recycle Bin (every fixed drive when `--drive` is absent); with `--drive` and `--to` saves a plan that copies the files out | `src/recover_args.rs:191-199` |
| `recover scan` | exactly one of `--image FILE` or `--volume X:` (needs `--allow-admin`); `--deep SCOPE`; `--to DIR`; `--max-candidates N`; `--allow-admin` | Shows the limits, then scans for deleted files. Read-only | `src/recover_args.rs:202-222` |
| `recover image` | `--volume X:` (required), `--to FILE` (required), `--allow-admin` (required) | Copies a volume sector by sector into a new image file with a SHA-256 sidecar | `src/recover_args.rs:225-237`, `../../i18n/en-US/cli.ftl:466` |
| `recover restore` | `--plan ID` (required), `--confirm CODE` (required), `--item N`, `--dry-run`, `--allow-admin`, `--format FORMAT` | Restores the files of a saved recovery plan into its destination. Never overwrites and never writes to the source | `src/recover_args.rs:240-275`, `../../i18n/en-US/cli.ftl:467` |

Flag details:

- `--image FILE`: a raw image file (`.img` or `.dd`); needs no administrator rights (`src/recover_args.rs:280-285`, `../../i18n/en-US/cli.ftl:468`).
- `--volume X:`: a volume such as `E:` read raw; needs `--allow-admin` (`src/recover_args.rs:287-292`, `../../i18n/en-US/cli.ftl:469`).
- `--deep SCOPE`: `off`, `free` or `whole`; default `free` (free space only) (`src/recover_args.rs:206-212`, `../../i18n/en-US/cli.ftl:470`).
- `--to DIR` (`recover scan`, `recover recycle-bin`): saves a restore plan that writes under this folder; it must be on another volume and disk than the source (`../../i18n/en-US/cli.ftl:471`). On `recover image`, `--to FILE` is the new image file, never overwritten, on another volume and disk (`../../i18n/en-US/cli.ftl:475`).
- `--max-candidates N`: the most deleted files to keep, range `1` to `1000000`; default `DEFAULT_MAX_CANDIDATES` (`100000`) (`src/recover_args.rs:19`, `:214-219`).
- `--item N` (repeatable): without it only intact files whose check did not fail are restored (`../../i18n/en-US/cli.ftl:476`).
- `--format FORMAT`: `text`, `json` or `markdown`; default `text`; conflicts with `--json` (`src/recover_args.rs:266-273`).
- `--json`: every recover subcommand takes it through the shared leaf (`src/recover_args.rs:312`); `recover restore` also accepts `--format`, and the two conflict (`src/recover_args.rs:272`).

## schedule

`schedule` shows or applies the scheduled scan and scheduled cleaning defined in `config.toml`; it needs no administrator rights (`src/schedule.rs:98-109`, `../../i18n/en-US/cli.ftl:526`). Each subcommand takes `--data-dir DIR`.

| Command | Effect | Source |
|---|---|---|
| `schedule show` | Shows what the settings file schedules. Changes nothing | `src/schedule.rs:99`, `../../i18n/en-US/cli.ftl:527` |
| `schedule apply [--dry-run]` | Registers or removes Candor's own tasks so Task Scheduler matches the settings file | `src/schedule.rs:100`, `../../i18n/en-US/cli.ftl:528` |
| `schedule remove [--dry-run]` | Removes both of Candor's own scheduled tasks | `src/schedule.rs:101`, `../../i18n/en-US/cli.ftl:529` |

`--dry-run` lists the Task Scheduler changes and makes none (`src/schedule.rs:217-223`, `../../i18n/en-US/cli.ftl:516`).

## privacy

Every privacy item is off until named, and what it loses is printed first (`src/privacy.rs:82-99`, `../../i18n/en-US/cli.ftl:552`). Each subcommand takes `--data-dir DIR`.

| Command | Arguments and flags | Effect | Source |
|---|---|---|---|
| `privacy list` | none | Lists the privacy items on this PC with what each one loses. Changes nothing | `src/privacy.rs:84`, `../../i18n/en-US/cli.ftl:553` |
| `privacy open` | `--item ID` (required, one) | Opens the browser's own clear-data page for the item; Candor changes nothing itself | `src/privacy.rs:85`, `../../i18n/en-US/cli.ftl:554` |
| `privacy plan` | `--item ID` (required, repeatable); `--json`, `--markdown`, `--html` (at most one) | Plans moving whole cookie files to quarantine (the browser must be closed). A dry run; confirm it with `candor clean run` | `src/privacy.rs:86-92`, `src/privacy.rs:189-203`, `../../i18n/en-US/cli.ftl:555` |

`ID` is a privacy item id as `candor privacy list` shows it (`../../i18n/en-US/cli.ftl:517`).

## `--data-dir`

`--data-dir DIR` is Candor's data folder (plans, history, audit log, logs, exclusions). Default: `%LOCALAPPDATA%\Candor` (`../../i18n/en-US/cli.ftl:156`). It is accepted by every `care`, `system`, `recover`, `schedule` and `privacy` runnable subcommand, and by `scan` only with `--report-only` (`src/args.rs:213-220`). The full resolution order is in [configuration](configuration.md).
