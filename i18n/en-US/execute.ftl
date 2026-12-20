# Cleanup execution text: outcomes, skip reasons, measurements. Ids start with "execute-".

execute-error-cancelled = The cleanup was cancelled; items already handled keep their results.
execute-error-exit-code = The Windows tool ended with exit code { $code }.
execute-error-elevated-failed = The administrator helper could not finish the operation.
execute-error-report-only = This item is shown for information only, so nothing was done to it.
execute-error-no-disk-cleanup-handler = Disk Cleanup has no known handler for rule { $rule }, so nothing was run.

execute-outcome-done = Done

execute-skip-excluded = Skipped: the path or rule is on your exclusion list.
execute-skip-protected = Skipped: the path is in a protected Windows or program area.
execute-skip-in-use = Skipped: a program has the file open.
execute-skip-cloud-placeholder = Skipped: the file is only in the cloud, so it was not downloaded or deleted.
execute-skip-reparse-point = Skipped: the item is a link or junction, which Candor never follows.
execute-skip-extra-hard-links = Skipped: the file has other names (hard links) outside the plan.
execute-skip-process-running = Skipped: the program that owns this data is running.
execute-skip-unreadable = Skipped: the item could not be read, so it could not be checked.
execute-skip-changed-since-plan = Skipped: the item changed after you reviewed the plan.
execute-skip-no-recycle-bin = Skipped: this drive has no Recycle Bin, and Candor never deletes instead.

execute-elevation-reason =
    { $program ->
        [dism] DISM
        [cleanmgr] Disk Cleanup
        [vssadmin] vssadmin
        [powercfg] powercfg
        [powershell] Windows PowerShell
       *[other] A Windows tool
    } needs administrator rights for { $items ->
        [one] the item you confirmed
       *[other] the { $items } items you confirmed
    }, because it changes files that Windows owns. Windows asks for your permission once.

execute-limitation-after-free-space = Free space on { $volume } could not be measured after the cleanup.
execute-limitation-cancelled = The cleanup stopped early; { $remaining } confirmed items were not handled.
execute-limitation-cancelled-why = You cancelled the cleanup.
execute-limitation-audit-halted = The cleanup stopped early because the audit log refused a record; { $remaining } confirmed items were not handled.
execute-limitation-quarantine-commit = The quarantine session could not be closed; Candor offers to resume or roll it back at the next start.
execute-limitation-held-until-purge = { $bytes } bytes were moved into quarantine on the same drive, so they free no space until the quarantine is purged.
execute-limitation-held-until-purge-why = Quarantine keeps the files so they can be restored.
execute-limitation-held-until-purge-how = Purge the quarantine (candor quarantine purge) to free the space; that cannot be undone.

execute-report-title = Cleanup report
execute-report-plan = Plan { $plan }, confirmed plan code { $hash }.
execute-report-results-heading = Items
execute-report-measurements-heading = Free space
execute-report-totals-heading = Totals
execute-report-elevations-heading = Administrator operations
execute-report-limitations-heading = Limitations
execute-report-column-item = Item
execute-report-column-path = Path
execute-report-column-action = Action
execute-report-column-size = Size
execute-report-column-outcome = Outcome
execute-report-column-volume = Drive
execute-report-column-before = Free before
execute-report-column-after = Free after
execute-report-column-freed = Freed
execute-report-not-measured = not measured
execute-report-bytes = { $bytes } bytes
execute-report-freed = { $bytes } bytes freed (measured)
execute-report-totals = { $done } done, { $skipped } skipped, { $failed } failed.
execute-report-held-until-purge = { $bytes } bytes are in quarantine on the same drive and free no space until the quarantine is purged.
execute-report-audit-head = Audit log head: record { $seq }, hash { $hash }.
execute-report-audit-empty = The audit log has no records.
execute-report-action =
    { $action ->
        [recycle] Recycle Bin
        [quarantine] Quarantine
        [permanent-delete] Permanent deletion
        [os-mechanism] Windows tool
       *[report-only] Report only
    }
