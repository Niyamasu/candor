# Text of the candor command-line program. Ids start with "cli-".
# Sizes, counts and dates arrive already formatted, as text arguments.

## Program and help.

cli-about = Candor: disk and memory analysis and careful cleaning for Windows. Scans change nothing; cleaning runs only a plan you confirmed by its code, and no command asks for administrator rights unless you allow it for one step.
cli-after-help = Press Ctrl+C to stop a command; a scan then prints what it found so far, marked as partial.
cli-scan-about = Find what takes space under a folder or a drive, from the largest down.
cli-resources-about = Show where memory goes and which applications use it, with plain-language explanations.
cli-arg-target = The folder or drive to scan, for example D:\Projects or C:
cli-arg-json = Write the report as JSON (with a schema_version field) instead of text.
cli-arg-top = How many rows each list shows (default 20).
cli-arg-old-days = Also list files last written at least this many days ago.
cli-arg-duplicates = Also look for duplicate files (reads file content; cloud-only files are never read).
cli-arg-min-dup-size = Smallest file size, in bytes, compared for duplicates (default 1 MiB). Needs --duplicates.
cli-arg-empty-folders = Also list empty folders.
cli-arg-broken-shortcuts = Also check .lnk shortcuts for missing targets (network targets are never checked).
cli-arg-watch = Print a report every SECONDS seconds until Ctrl+C.
cli-arg-samples = How many samples to take (default 2 without --watch, so CPU use is known).
cli-arg-self-cost = Also show how much memory and CPU Candor itself uses.

## Messages on standard error.

cli-error = candor: { $detail }
cli-cancelling = Stopping after the current step. Press Ctrl+C again to quit at once.
cli-ctrl-c-unavailable = Ctrl+C cannot stop this command cleanly here; it will end the program at once.
cli-priority-not-lowered = The scan runs at normal priority, because background priority was refused ({ $error }).
cli-unsupported-os = Candor reads Windows data and runs only on Windows.
cli-progress-scanning = Scanning: { $done } entries, { $size } { $path }
cli-progress-hashing = Comparing possible duplicates: { $done } files, { $size } read
cli-progress-shortcuts = Checking shortcuts: { $done }
cli-progress-sampling = Sampling: { $done }

## Shared table columns.

cli-column-logical = Logical
cli-column-on-disk = On disk
cli-column-path = Path
cli-column-drive = Drive
cli-column-file-system = File system
cli-column-used = Used
cli-column-free = Free
cli-column-total = Total
cli-column-label = Label
cli-column-type = Type
cli-column-files = Files
cli-column-last-write = Last write
cli-column-private = Private
cli-column-commit = Commit
cli-column-cpu = CPU
cli-column-processes = Procs
cli-column-application = Application

## Limitations: what cannot be done, why, and how to enable it.

cli-heading-limitations = What this result cannot show
cli-limitation-what = - { $text }
cli-limitation-why = Why: { $text }
cli-limitation-how = How to enable it: { $text }
cli-limitation-drives-what = The list of drives and their free space is missing.
cli-limitation-drives-why = Windows did not return the volume list: { $error }
cli-limitation-services-what = Services are not shown by name, so service host processes are listed one by one.
cli-limitation-services-why = Windows did not return the service list: { $error }
cli-limitation-self-cost-what = Candor's own memory and CPU use is not shown.
cli-limitation-self-cost-why = Candor's own process was not in the process list, or its counters could not be read.
cli-limitation-audit-not-written = Some audit records of this step could not be written; the step itself already happened and is recorded in history.

## candor scan

cli-scan-title = Candor scan of { $target }
cli-scan-status-completed = Every folder that could be opened was read.
cli-scan-status-cancelled = Stopped with Ctrl+C: this result is partial. Folders not read are marked with "+", and their sizes are at least what is shown.
cli-scan-status-truncated = The scan reached its size limit: this result is partial (see below).
cli-scan-totals = Files: { $files }. Folders: { $folders }. Size: { $logical } logical, { $allocated } on disk.
cli-scan-totals-skipped = Not followed or not read: { $links } links and junctions, { $cloud } cloud-only items. Counted once: { $repeats } extra hard-link names.
cli-scan-incomplete-note = A "+" after a size means part of it could not be read, so the real size is at least that much.
cli-scan-nothing-found = (nothing)
cli-scan-no-extension = (none)
cli-scan-heading-drives = Space per drive
cli-scan-heading-top-level = Largest items in { $target }
cli-scan-heading-largest-folders = Largest folders
cli-scan-heading-largest-files = Largest files
cli-scan-heading-types = Space per file type
cli-scan-heading-old = Files last written more than { $days } days ago
cli-scan-old-summary = Old files: { $count }, taking { $logical } logical and { $allocated } on disk. Files without a last-write time: { $unknown }.
cli-scan-heading-duplicates = Duplicate files of at least { $size }
cli-scan-duplicates-summary = Groups of identical files: { $groups }. Space taken by the extra copies: { $redundant }. Content read: { $read }.
cli-scan-duplicates-cloud = Cloud-only files not compared, because reading them would download them: { $count }.
cli-scan-duplicates-cancelled = Stopped with Ctrl+C: the groups shown are correct, but more may exist.
cli-scan-duplicate-group = { $copies } copies of { $size } ({ $redundant } in extra copies):
cli-scan-heading-empty = Empty folders
cli-scan-empty-summary = Empty folders: { $count } (the topmost are listed). Not counted, because something under them could not be read: { $unknown }.
cli-scan-heading-shortcuts = Shortcuts
cli-scan-shortcuts-summary = Shortcuts checked: { $checked }. Broken: { $broken }. Shortcuts that are not plainly valid:
cli-scan-shortcuts-cancelled = Stopped with Ctrl+C: not every shortcut was checked.
cli-scan-shortcut-target = Target: { $target }
cli-scan-heading-unreadable = Paths that could not be read
cli-scan-unreadable-summary = Paths that could not be read completely: { $count }. Sizes above them are at least what is shown.
cli-scan-unreadable-more = ... and { $count } more (use --top to show more, or --json for all of them).
cli-scan-unreadable-none = None.

## candor resources

cli-resources-title = Sample { $sample } of { $planned }. Processes listed: { $processes }; could not be opened: { $denied }.
cli-resources-cancelled = Stopped with Ctrl+C: this is the latest sample taken.
cli-resources-heading-memory = Memory
cli-resources-memory-totals = Physical memory { $total }, available { $available }. Committed { $commit } of a { $limit } limit.
cli-resources-lines-sum-exact = These lines add up exactly to the physical memory total.
cli-resources-lines-sum-differs = These lines do not add up exactly to the physical memory total (see the notes).
cli-resources-reconcile-failed = The memory lines could not be computed: { $error }
cli-resources-heading-applications = Applications, by private memory
cli-resources-heading-growth = Memory that keeps growing
cli-resources-growth-waiting = The "keeps growing" check needs { $needed } samples; { $samples } taken so far.
cli-resources-growth-none = No process showed steady memory growth.
cli-resources-heading-self-cost = Candor's own cost
cli-resources-self-cost = Process { $pid }: working set { $working } (peak { $peak }), private commit { $commit }, CPU time { $seconds } s, CPU use { $cpu }.

## Errors (every error is shown through one of these messages, never as English program text).

cli-error-text = A message could not be displayed in this language.
cli-error-output = The output could not be written (system error { $code }).
cli-error-json = The JSON output could not be built.
cli-error-target = The path { $path } cannot be used (system error { $code }).
cli-error-read-file = { $path } could not be read (system error { $code }).
cli-error-write-file = { $path } could not be written (system error { $code }).
cli-error-no-data-dir = Candor's data folder is unknown. Give one with --data-dir.
cli-error-plan-not-found = No saved plan has the id { $id }. Run "candor clean plan" first and use the id it prints.
cli-error-plan-unreadable = The saved plan { $path } cannot be read. Make a new plan with "candor clean plan".
cli-error-session-not-found = No quarantine session { $id } was found. "candor undo list" shows the sessions; add --volume for a drive Candor has not cleaned yet.
cli-error-history-not-found = History has no record { $id }. "candor history" lists them.
cli-error-no-report = History record { $id } has no saved report of that kind.
cli-error-nothing-selected = No item is selected, so nothing was done. Choose items with --item.
cli-error-unknown-rule = The rule file has no rule { $id }.
cli-error-needs-admin = Items { $items } need administrator rights. Nothing was done. Run again with --allow-admin to let Candor ask for them for those steps only, or leave those items out.

## Phase 2 commands: help.

cli-clean-about = Plan a cleanup (a dry run that changes nothing), then run exactly the plan you confirmed.
cli-clean-plan-about = Build a cleanup plan from the rules and show it with its plan code. Nothing is changed.
cli-clean-run-about = Run a saved plan, confirmed by the plan code that "clean plan" printed.
cli-undo-about = Put back files that Candor moved to its quarantine.
cli-undo-list-about = List the quarantine sessions.
cli-undo-show-about = Show the items of one quarantine session.
cli-undo-restore-about = Restore items of a quarantine session to where they were.
cli-undo-recover-about = Finish (--resume) or undo (--roll-back) a quarantine session that was interrupted.
cli-quarantine-about = Manage Candor's quarantine.
cli-quarantine-purge-about = Delete quarantined items permanently. Without --confirm it only shows what would be deleted and its purge code.
cli-history-about = List past scans, cleanups, restores and purges, with free space before and after.
cli-report-about = Print the saved report of a history record.
cli-exclude-about = Manage the exclusion list: paths and rules Candor never cleans.
cli-exclude-list-about = Show the exclusion list.
cli-exclude-add-about = Add a path or a rule to the exclusion list.
cli-exclude-remove-about = Remove a path or a rule from the exclusion list.
cli-audit-about = Check Candor's audit log.
cli-audit-verify-about = Recompute the audit log's hash chain; an edited, deleted or reordered record is reported.
cli-arg-data-dir = Candor's data folder (plans, history, audit log, logs, exclusions). Default: %LOCALAPPDATA%\Candor.
cli-arg-rules = A rule file to use instead of the built-in rules.
cli-arg-rule = Only use this rule (repeat for more).
cli-arg-markdown = Write the report as Markdown.
cli-arg-plan = The id of the saved plan, as "clean plan" printed it.
cli-arg-confirm = The plan code that "clean plan" printed. The run is refused when the plan changed.
cli-arg-item = Only this item (repeat for more). Without it, the pre-selected items run; Review items are never pre-selected.
cli-arg-dry-run = Show what would be done, and change nothing.
cli-arg-resume = Finish the steps the interrupted run started; items it never reached stay where they are.
cli-arg-roll-back = Put every item of the session back where it was.
cli-arg-allow-admin = Let Candor ask for administrator rights, only for the selected steps that need them; the reason is shown first.
cli-arg-volume = Also look on this drive, for example D:\ (repeat for more).
cli-arg-session = The quarantine session id, as "undo list" shows it.
cli-arg-purge-confirm = The purge code that the same command printed without --confirm. Only then are the items deleted permanently.
cli-arg-kind = Only records of this kind.
cli-arg-history-id = The history record id, as "candor history" shows it.
cli-arg-path = The path.
cli-arg-exclude-rule = The rule id, for example browser.chrome.cache.
cli-arg-exact = Only this exact path, not what is below it.

## Phase 2 commands: plans and runs.

cli-value-unknown = unknown
cli-clean-mark-selected = [x]
cli-clean-mark-not-selected = [ ]
cli-clean-item = { $mark } { $item }. { $risk }, { $action }, { $size }: { $path }
cli-clean-item-detail = {"    "}Why: { $reason } Rule: { $rule }.
cli-clean-item-command = {"    "}Runs the Windows tool %SystemRoot%\{ $program }.
cli-clean-warning = { $path }: { $warning }
cli-clean-skipped = { $path }: { $reason } (rule { $rule })
cli-clean-plan-next = To run the items marked [x]: candor clean run --plan { $plan } --confirm { $hash }
cli-clean-plan-review-note = Items marked [ ] run only when you name them with --item. Review items are never pre-selected.
cli-clean-plan-permanent-note = Nothing is deleted permanently by a cleanup: files go to the Recycle Bin or to Candor's quarantine. Deleting quarantined files permanently is a separate step: candor quarantine purge.
cli-clean-preview-title = Dry run of the confirmed plan (code { $hash }): { $items } items would run.
cli-clean-preview-skip = {"    "}Would be skipped now: { $reason }
cli-clean-preview-nothing-changed = Dry run: nothing was changed.
cli-clean-elevation-notice = Candor will ask for administrator rights to run %SystemRoot%\{ $program }: { $reason }
cli-clean-run-title = Ran plan { $plan } (code { $hash }).
cli-clean-result-done = Item { $item }: done.
cli-clean-result-skipped = Item { $item }: { $reason }
cli-clean-result-failed = Item { $item }: failed, { $reason }
cli-clean-run-space-heading = Free space, measured before and after
cli-clean-run-space = { $volume }: { $before } before, { $after } after ({ $freed } freed).
cli-clean-run-recorded = Recorded in history as record { $history }. "candor report { $history }" prints the report.

## Phase 2 commands: undo and purge.

cli-undo-list-title = Quarantine sessions
cli-undo-none = None.
cli-undo-session = { $session } ({ $date }, { $volume }, { $phase }): { $stored } items in quarantine ({ $bytes }), { $restored } restored, { $purged } purged.
cli-undo-retention-offer = Session { $session } is older than { $days } days and still holds { $items } items ({ $bytes }). You can delete them with: candor quarantine purge { $session }
cli-undo-show-plan = From plan { $plan } (code { $hash }).
cli-undo-item = { $item }. { $state }, { $bytes }: { $path }
cli-undo-state-original = not moved
cli-undo-state-moving = being moved (unfinished)
cli-undo-state-stored = in quarantine
cli-undo-state-restoring = being restored (unfinished)
cli-undo-state-purging = being deleted (unfinished)
cli-undo-state-restored = restored
cli-undo-state-purged = deleted permanently
cli-undo-phase-open = unfinished
cli-undo-phase-committed = finished
cli-undo-phase-rolled-back = rolled back
cli-undo-restore-preview = Dry run of a restore from session { $session }:
cli-undo-restore-would = Item { $item } would go back to { $path }
cli-undo-restore-would-not = Item { $item } is not in quarantine, so it would not be restored ({ $path })
cli-undo-restored = Item { $item } is back at { $path }
cli-undo-refused = Item { $item } was not restored: { $reason }
cli-undo-outcome-unknown = One item has an outcome this version cannot show; it was not counted as restored.
cli-undo-unfinished-hint = {"    "}Session { $session } was interrupted. Finish it with: candor undo recover { $session } --resume, or undo it with: candor undo recover { $session } --roll-back
cli-undo-recover-not-needed = Session { $session } is not unfinished; nothing to recover, and nothing was changed.
cli-undo-recover-resumed = Session { $session } was resumed:
cli-undo-recover-rolled-back = Session { $session } was rolled back:
cli-undo-recover-unreached = Items the interrupted run never reached were left where they are; make a new plan to clean them.
cli-purge-title = Purge plan for session { $session }: these items would be deleted permanently.
cli-purge-line = { $item }. { $bytes }: { $path }
cli-purge-total = Total: { $bytes }.
cli-purge-next = To delete them permanently: candor quarantine purge { $session } --confirm { $hash }
cli-purge-done = Deleted permanently: { $items } items, { $planned } planned; free space changed by { $measured }.
cli-purge-failed = Item { $item } was not deleted: { $reason }

## Phase 2 commands: history, exclusions and audit.

cli-history-title = History
cli-history-none = No records yet.
cli-history-record = { $id }. { $kind }, { $date }: { $items } items done.
cli-history-space = {"    "}{ $volume }: { $before } free before, { $freed } bytes freed.
cli-history-kind-scan = Scan
cli-history-kind-scheduled-scan = Scheduled scan
cli-history-kind-cleanup = Cleanup
cli-history-kind-restore = Restore
cli-history-kind-purge = Purge
cli-history-kind-recovery = Recovery
cli-history-kind-other = Other
cli-exclude-title = Exclusion list
cli-exclude-none = Empty.
cli-exclude-scope-exact = only this path
cli-exclude-scope-subtree = this path and everything below it
cli-exclude-path = Path { $path } ({ $scope })
cli-exclude-rule = Rule { $id }
cli-exclude-file-key = File { $key }
cli-exclude-added = Added. The list is in { $file }.
cli-exclude-removed = Removed. The list is in { $file }.
cli-exclude-not-found = That entry was not in the list ({ $file }).
cli-audit-problem = { $path }, line { $line }: { $problem }
cli-audit-records-after-history = Note: { $count } audit records are newer than the last history entry (a step may have stopped before it was recorded); this is not a sign of editing.

## Phase 3: startup items, installed software and disk health.

cli-startup-about = List startup items (Run keys, Startup folders, scheduled tasks, services, browser extensions) with publisher, state and risk. Reads only.
cli-startup-plan-about = Plan disabling or enabling startup items (a dry run that changes nothing); run it with "candor startup run".
cli-startup-undo-about = Plan undoing applied startup changes; a value changed since Candor wrote it is reported, never overwritten.
cli-software-about = List installed programs with reported and measured size, install date and last use (approximate or Unknown). Reads only.
cli-software-plan-about = Plan uninstalling programs through their own uninstaller or msiexec /x (a dry run that starts nothing).
cli-software-leftovers-about = Find folders that no installed program claims, as a cleanup plan of Review items (never pre-selected); run it with "candor clean run".
cli-disks-about = Report drive type, TRIM, NVMe health and temperature, battery health, BitLocker status (report only) and the free-space trend.
cli-disks-plan-about = Plan disk maintenance with Windows' own tools only (Optimize-Volume, chkdsk /scan); Advanced items, with a restore point offered first.
cli-system-run-about = Run a saved plan, exactly as confirmed by its plan code.
cli-arg-disable = Stop the items from starting.
cli-arg-enable = Let the items start again.
cli-arg-startup-id = A startup item id, as listed by "candor startup" (repeatable).
cli-arg-program-id = A program id, as listed by "candor software" (repeatable).
cli-arg-change = A change number from history to undo (repeatable; all applied changes when absent).
cli-arg-boot-history = Also read the boot-time history from the event log (needs administrator rights).
cli-arg-allow-admin-boot = Let Candor ask for administrator rights once, only to read the boot-time history.
cli-arg-restore-point = Create a restore point before the Advanced items (when the plan offers one).
cli-arg-no-restore-point = Do not create a restore point; the Advanced items still run.
cli-error-plan-kind-mismatch = The saved plan { $id } belongs to another command (startup, software or disks). Nothing was done.
cli-error-restore-point-answer = This plan offers a restore point before its Advanced items. Run again with --restore-point or --no-restore-point. Nothing was done.
cli-startup-heading = Startup items: { $count }
cli-startup-item = [{ $risk }] { $id }  { $kind }: { $name }
cli-startup-item-detail = { "    " }State: { $state }. Publisher: { $publisher }.
cli-startup-item-target = { "    " }Program: { $target }
cli-startup-item-report-only = { "    " }Reported only: { $why }
cli-startup-item-how = { "    " }To change it: { $how }
cli-startup-item-note = { "    " }Note: { $note }
cli-startup-state-approval = { $state ->
        [enabled] enabled
        [disabled] disabled{ $since ->
            [none] {""}
           *[other] { " " }since { $since }
        }
        [not-set] enabled (no approval value)
       *[unknown] unknown approval value (never changed)
    }
cli-startup-state-run-once = runs once at the next sign-in
cli-startup-state-service = start { $start ->
        [0] boot
        [1] system
        [2] automatic
        [3] manual
        [4] disabled
       *[other] type { $start }
    }{ $delayed ->
        [true] { " " }(delayed)
       *[false] {""}
    }, { $running ->
        [running] running
        [stopped] stopped
       *[other] other state
    }
cli-startup-state-task = { $state ->
        [enabled] enabled
       *[disabled] disabled
    }{ $hidden ->
        [true] { " " }(hidden)
       *[false] {""}
    }
cli-startup-state-extension = { $state ->
        [enabled] enabled in the browser
        [disabled] disabled in the browser
       *[unknown] state not recorded
    }
cli-startup-boot-history = Boot-time history: { $count } boots; the latest took { $latest } ms.
cli-startup-boot-needs-admin = The boot-time history needs administrator rights. Run again with --boot-history --allow-admin to let Candor ask for them only for that read.
cli-startup-boot-elevation-why = Candor asks for administrator rights now only to read the boot-time history (Diagnostics-Performance event log), which Windows shows only to administrators. Nothing is changed.
cli-startup-boot-unavailable = The boot-time history could not be read; the list is shown without it.
cli-software-heading = Installed programs: { $count }. Reported by installers: { $reported }. Measured: { $measured } ({ $unmeasured } not measured).
cli-software-hidden = Not listed: { $system } system components, { $children } updates and child entries, { $unnamed } without a name, { $frameworks } frameworks.
cli-software-program = { $id }  { $name }{ $version ->
        [none] {""}
       *[other] { " " }{ $version }
    }{ $publisher ->
        [none] {""}
       *[other] { " " }({ $publisher })
    }
cli-software-program-detail = { "    " }Reported: { $reported ->
        [none] unknown
       *[other] { $reported }
    }. Measured: { $measured ->
        [none] unknown
       *[other] { $measured }
    }. Install date: { $installed ->
        [none] not recorded
       *[other] { $installed }
    }. Last seen used (approximate): { $lastuse ->
        [none] Unknown
       *[other] { $lastuse }
    }. Uninstall: { $uninstall ->
        [command] its own uninstaller
        [open-settings-apps] Settings > Apps
       *[unavailable] not available
    }.
cli-disks-drive = Drive { $drive }{ $model ->
        [none] {""}
       *[other] { " " }{ $model }
    }: { $bus ->
        [nvme] NVMe
        [sata] SATA
        [ata] ATA
        [scsi] SCSI
        [sas] SAS
        [usb] USB
        [raid] RAID
        [sd-card] SD card
        [virtual] virtual
       *[other] other bus
    }, { $media ->
        [ssd] SSD
        [hdd] HDD
       *[unknown] type unknown
    }, TRIM supported: { $trim ->
        [true] yes
        [false] no
       *[unknown] unknown
    }, size { $size ->
        [none] unknown
       *[other] { $size }
    }, volumes { $letters ->
        [none] none
       *[other] { $letters }
    }.
cli-disks-nvme = { "    " }NVMe health: { $used }% used, { $spare }% spare (threshold { $threshold }%), { $media } media errors, critical warning { $warning }, { $temperature } °C, { $hours } power-on hours.
cli-disks-health-answer = { "    " }{ $what ->
        [nvme] NVMe health
       *[other] { $what }
    }: { $state ->
        [not-available] health not available through this connection{ $code ->
            [none] {""}
           *[other] { " " }(code { $code })
        }
        [needs-admin] needs administrator rights
        [unreadable] the answer could not be read
       *[not-applicable] not applicable to this drive
    }
cli-disks-volume = Volume { $volume } ({ $fs }): { $free } free of { $total } ({ $percent }). Trend: { $trend ->
        [days-until-full] full in about { $days } days at the current rate
        [not-shrinking] free space is not shrinking
        [poor-fit] the samples do not follow a line; series only
       *[not-enough-data] not enough samples yet
    }.
cli-disks-os-trim = Windows sends TRIM: NTFS { $ntfs ->
        [enabled] yes
        [disabled] no
       *[unknown] unknown
    }, ReFS { $refs ->
        [enabled] yes
        [disabled] no
       *[unknown] unknown
    }.
cli-disks-battery-unreadable = Battery health: the power state could not be read.
cli-disks-battery = Battery { $index }: designed { $designed ->
        [none] unknown
       *[other] { $designed }
    }{ $relative ->
        [true] { " " }(relative units)
       *[false] { " " }mWh
    }, full charge { $full ->
        [none] unknown
       *[other] { $full }
    }{ $relative ->
        [true] { " " }(relative units)
       *[false] { " " }mWh
    }, { $cycles ->
        [none] unknown
       *[other] { $cycles }
    } cycles, wear { $wear ->
        [none] unknown
       *[other] { $wear }%
    }.
cli-disks-bitlocker-volume = BitLocker { $volume }: protection { $protection ->
        [on] on
        [off] off
       *[unknown] unknown
    }, encrypted { $encrypted } (report only).
cli-disks-bitlocker-unknown = BitLocker status unknown ({ $reason ->
        [tool-failed] manage-bde failed or needs administrator rights, exit code { $code }
        [not-run] manage-bde could not be started
       *[unrecognized] the output was not recognized
    }); report only, nothing is changed.
cli-system-plan-saved = Saved as plan { $id }. Plan code: { $code }. Run it with: candor { $area } run --plan { $id } --confirm { $code } (add --item N for each numbered item you choose)
cli-system-run-item = [{ $risk }] { $item } { $title }: { $outcome }
cli-system-run-history = Recorded in history as { $id }.
cli-system-run-free-space = Free space on { $volume }: { $before } before, { $after ->
        [none] unknown
       *[other] { $after }
    } after{ $freed ->
        [none] {""}
       *[other] { " " }({ $freed } freed)
    }.
cli-system-elevation-reason = Item { $item } ({ $title }) changes a machine-wide setting that Windows allows only to administrators; Candor asks for administrator rights for that step only.
cli-system-elevation-reason-maybe = Item { $item } ({ $title }) may need administrator rights: only if Windows refuses the change for this account does Candor ask for them, for that step only.
cli-system-elevation-restore-point = The restore point you asked for needs administrator rights; Candor asks for them for that step only.

## Phase 4: candor recover (part H.2) and the fast scan (A10)

cli-recover-about = Recover files deleted by other means: the Recycle Bin, deleted file-system entries and a deep scan. Separate from "candor undo", which restores what Candor itself cleaned.
cli-recover-limits-about = Show what recovery can and cannot do for a source, without scanning it.
cli-recover-recycle-bin-about = List the Recycle Bin (no administrator rights). With --drive and --to, save a plan that copies the files out; the bin is left untouched.
cli-recover-scan-about = Show the limits, then scan an image file (no administrator rights) or a volume (only with --allow-admin) for deleted files. Read-only.
cli-recover-image-about = Copy a whole volume, sector by sector, into a new image file with a SHA-256 sidecar, so later scans read the copy instead of a live disk. Needs administrator rights.
cli-recover-restore-about = Restore the files of a saved recovery plan, confirmed by its code, into its destination folder. Never overwrites and never writes to the source volume or disk.
cli-arg-recover-image = A raw image file (.img or .dd) to read; needs no administrator rights.
cli-arg-recover-volume = A volume such as E: to read raw; needs --allow-admin.
cli-arg-recover-deep = Deep scan (carving): off, free (free space only, the default) or whole (the entire source).
cli-arg-recover-to = Save a restore plan that writes under this folder; it must be on another volume and disk than the source.
cli-arg-recover-drive = The drive root (or the folder holding $Recycle.Bin) to list; every fixed drive when absent.
cli-arg-recover-max-candidates = The most deleted files to keep (default 100000); the rest are counted as a limitation.
cli-arg-recover-allow-admin = Let Candor ask for administrator rights once, only to read the volume raw, after showing why.
cli-arg-recover-image-to = The new image file; it is never overwritten and must be on another volume and disk.
cli-arg-recover-item = Restore only this numbered file (repeatable). When absent, only intact files whose check did not fail are restored; partly overwritten, unrecoverable or damaged files must be named with --item.
cli-arg-recover-format = The result format: text, json or markdown.
cli-arg-fast = Build the tree from the volume's master file table (NTFS only, whole drive). Faster, labelled "snapshot", needs --allow-admin.
cli-arg-allow-admin-fast = Let Candor ask for administrator rights once, only to read the master file table, after showing why.
cli-recover-limits-title = Before you scan: what recovery can and cannot do here
cli-recover-limit-what = - { $what }
cli-recover-limit-why =     Why: { $why }
cli-recover-limit-how =     What you can do: { $how }
cli-recover-found = Deleted files found: { $count }
cli-recover-candidate = #{ $id }  { $condition }, { $verification }  { $size }  [{ $source }]  { $path }
cli-recover-source-recycle-bin = Recycle Bin
cli-recover-source-shadow-copy = shadow copy
cli-recover-source-entry = deleted entry
cli-recover-source-carved = deep scan
cli-recover-not-checked = Not checked:
cli-recover-plan-saved = Restore plan { $plan } saved. Check the list above, then run: candor recover restore --plan { $plan } --confirm { $code } --dry-run
cli-recover-no-plan = Nothing was written. Add --to <folder on another drive> to save a restore plan.
cli-recover-preview-title = Dry run of plan { $plan }: these files would be written under { $folder }
cli-recover-preview-item = #{ $id }  { $path }  { $size }  { $condition }, { $verification }  ->  { $destination }
cli-recover-preview-nothing-written = Dry run: nothing was written. Run again without --dry-run to restore.
cli-recover-result-item = #{ $id }: { $outcome }
cli-recover-result-totals = Restored { $files } files ({ $bytes }).
cli-recover-image-done = Image { $path } written ({ $size }), SHA-256 { $sha256 }, sidecar { $sidecar }.
cli-recover-elevation-notice = Candor will ask for administrator rights for one operation: { $operation } Why: { $reason }
cli-recover-candidate-planned = {"    "}Restores to { $destination }
cli-recover-candidate-review = {"    "}Not restored unless you add --item { $id }; it would go to { $destination }
cli-recover-candidate-not-in-plan = {"    "}Not in the restore plan: no readable data is left for item { $id }.
cli-error-recovery-plan-not-found = No saved recovery plan has the id { $id }. Run "candor recover scan" or "candor recover recycle-bin" with --to first and use the plan id it prints.
cli-error-recovery-needs-admin = Reading drive { $drive } for recovery needs administrator rights. Nothing was done. Run again with --allow-admin to let Candor ask for them for this read only, or scan an image file of the drive instead.
cli-error-recovery-image-not-raw = { $path } is a virtual disk (VHD or VHDX), not a raw sector image, so Candor cannot read it as one. Nothing was read. Make a raw image with "candor recover image", or attach the virtual disk in Windows and scan its drive with --volume and --allow-admin.
cli-error-fast-scan-root = The fast scan reads a whole NTFS volume: give its drive root (such as D:), not { $path }. Nothing was read.
cli-fast-scan-notice = Candor will ask for administrator rights for one operation: { $operation } Why: { $reason }

## Phase 5: HTML reports, the scheduled scan and cleaning, scheduling, privacy (G), data folder

cli-arg-html = Write the report as one self-contained HTML page (no script, no external link).
cli-arg-scheduled = Run as the scheduled-cleaning task: only Safe rules you listed, and only a plan.
cli-arg-plan-only = Prepare the plan and stop; nothing is cleaned until you confirm it with "candor clean run".
cli-arg-report-only = Run as the scheduled scan: read the profile's target, record the reports and history, and print nothing else. It changes nothing.
cli-arg-profile = The scan profile: the file profiles\NAME.toml in the data folder.
cli-arg-schedule-dry-run = List the Task Scheduler changes, and make none.
cli-arg-privacy-item = A privacy item id, as "candor privacy list" shows it.
cli-scan-recorded = Scheduled scan recorded as history record { $id }; reports: { $paths }. Nothing was changed.
cli-error-scan-profile-name = The scan profile name { $name } cannot be used: a name is 1 to 64 letters, digits, hyphens or underscores. Nothing was scanned.
cli-error-scan-profile-too-large = The scan profile { $name } cannot be used: its file is larger than 64 KiB. Fix or delete the file, then run the command again. Nothing was scanned.
cli-error-scan-profile-invalid = The scan profile { $name } cannot be used: its file is not valid TOML, or it has a key other than schema_version, target and top. Fix the file, then run the command again. Nothing was scanned.
cli-error-scan-profile-version = The scan profile { $name } cannot be used: its file must hold schema_version = 1. Fix the file, then run the command again. Nothing was scanned.
cli-error-scan-profile-target = The scan profile { $name } cannot be used: its target must be an absolute path, such as D:\ or D:\Photos. Fix the file, then run the command again. Nothing was scanned.
cli-error-program-path = Candor could not find the path of its own program (system error { $code }), so it cannot name it in a scheduled task. Nothing was changed.
cli-error-data-location = Candor could not check for portable.marker at { $path } (Windows error { $code }), so it did not guess where its data folder is.
cli-schedule-about = Show or apply the scheduled scan and scheduled cleaning from the settings file (current user, no administrator rights).
cli-schedule-show-about = Show what the settings file schedules. Changes nothing.
cli-schedule-apply-about = Register or remove Candor's own tasks so Task Scheduler matches the settings file.
cli-schedule-remove-about = Remove both of Candor's own scheduled tasks.
cli-schedule-config-missing = No settings file yet ({ $path }); nothing is scheduled.
cli-schedule-config-file = Settings file: { $path }
cli-schedule-scan = Scheduled scan: { $when }, profile { $profile }. It only writes a report; it changes nothing.
cli-schedule-scan-none = Scheduled scan: none.
cli-schedule-clean = Scheduled cleaning: { $when }, Safe rules { $rules }. It only prepares a plan; nothing is cleaned until you confirm it with "candor clean run".
cli-schedule-clean-off = Scheduled cleaning: off.
cli-schedule-clean-incomplete = Scheduled cleaning: turned on but incomplete. It needs a time and at least one Safe rule in config.toml; "candor schedule apply" refuses it until both are set.
cli-schedule-when-daily = every day at { $time }
cli-schedule-when-weekly = every { $days } at { $time }
cli-schedule-day = { $day ->
    [1] Sunday
    [2] Monday
    [3] Tuesday
    [4] Wednesday
    [5] Thursday
    [6] Friday
   *[7] Saturday
}
cli-schedule-task-register = Register { $path }: { $program } { $arguments }
cli-schedule-task-remove = Remove { $path } (if it exists)
cli-schedule-dry-run = Dry run: Task Scheduler was not changed.
cli-schedule-applied = Task Scheduler now matches the settings file.
cli-privacy-about = Privacy cleaning: every item is off until you name it, and what it loses is shown first.
cli-privacy-list-about = List the privacy items on this PC with what each one loses. Changes nothing.
cli-privacy-open-about = Open the browser's own clear-data page for an item (the default way). Candor changes nothing itself.
cli-privacy-plan-about = Plan moving whole cookie files to quarantine (the browser must be closed). A dry run: confirm it with "candor clean run".
cli-privacy-intro = Every item is off until you name it. What it loses comes first.
cli-privacy-item = { $id }: { $label }
cli-privacy-loss = Loses: { $loss }
cli-privacy-routes = Ways to clear it: { $routes }
cli-privacy-route = { $route ->
    [browser-page] the browser's own clear-data page (default)
    [native-whole-file] whole cookie files to quarantine, with the browser closed
   *[os-mechanism] the Windows mechanism
}
cli-privacy-note = Note: { $note }
cli-privacy-opened = Opened the browser's own clear-data page for { $id }. Choose there what to clear; Candor changed nothing.
cli-privacy-plan-empty = No cookie file was found for the chosen items, so the plan is empty.
