# Care plans (parts D, E and F): confirmation errors and the restore-point offer.
# The dry run, the outcome of every item and the restore point, and run limitations.

care-error-hash-mismatch = The plan changed since you read it. Nothing was changed; build the plan again and confirm the new code.
care-error-unknown-item = Item { $item } is not in this plan. Use the item numbers the dry run shows.
care-error-duplicate-item = Item { $item } appears twice in this plan. Name each item once.
care-error-preselected = Item { $item } was selected in advance, but only Safe items may be. Build the plan again.
care-error-restore-point-not-offered = No restore point was offered for this plan. Run it again with --no-restore-point.
care-error-drifted = Item { $item } changed since Candor read it, so Candor did not overwrite it. Build the plan again to see its current value.
care-error-encode = The plan could not be written down for checking. Nothing was changed.
care-restore-point-offer = A restore point can be created before the Advanced items. Windows allows one every 24 hours.
care-restore-point-skipped-recent = No restore point is offered: one was attempted less than 24 hours ago.
care-restore-point-created = A restore point was created.
care-restore-point-refused = Windows did not create a restore point (exit code { $code }), so the Advanced items were skipped; the other items ran as listed.
care-restore-point-not-requested = No restore point was requested for this run.
care-restore-point-failed = The restore-point tool could not run, so the Advanced items were skipped.
care-dry-run-header = Dry run: { $count } changes are planned. Nothing is written until you confirm code { $hash }.
care-dry-run-startup = { $item }. [{ $risk ->
        [safe] Safe
        [review] Review
       *[advanced] Advanced
    }] { $title }: startup approval { $previous ->
        [absent] absent
        [enabled] enabled
        [disabled] disabled
       *[unknown] unknown
    } becomes { $new ->
        [absent] absent
        [enabled] enabled
        [disabled] disabled
       *[unknown] unknown
    }.
care-dry-run-service = { $item }. [{ $risk ->
        [safe] Safe
        [review] Review
       *[advanced] Advanced
    }] { $title }: start type { $previous ->
        [auto] automatic
        [auto-delayed] automatic (delayed)
        [demand] manual
        [disabled] disabled
        [boot] boot
       *[system] system
    } becomes { $new ->
        [auto] automatic
        [auto-delayed] automatic (delayed)
        [demand] manual
        [disabled] disabled
        [boot] boot
       *[system] system
    }.{ $previous ->
        [disabled] { $new ->
            [demand] { " " }A service Candor enables starts as manual; if it was automatic before it was disabled, set that again in Services.
           *[other] {""}
        }
       *[other] {""}
    }
care-dry-run-task = { $item }. [{ $risk ->
        [safe] Safe
        [review] Review
       *[advanced] Advanced
    }] { $title }: scheduled task { $previous ->
        [enabled] enabled
       *[disabled] disabled
    } becomes { $new ->
        [enabled] enabled
       *[disabled] disabled
    }.
care-dry-run-uninstall = { $item }. [{ $risk ->
        [safe] Safe
        [review] Review
       *[advanced] Advanced
    }] { $title }: the program's own uninstaller starts. Candor cannot undo this; free space is measured before and after.
care-dry-run-mechanism = { $item }. [{ $risk ->
        [safe] Safe
        [review] Review
       *[advanced] Advanced
    }] { $title }: Windows runs { $command }. Candor cannot undo this.
care-dry-run-needs-admin = This item needs the administrator helper; Candor asks first and starts it only if you allow it.
care-dry-run-nothing-written = This was a dry run: nothing was changed.
care-outcome-applied = Changed and checked.
care-outcome-completed = Finished (exit code { $code }).
care-outcome-drifted = Not changed: the setting is no longer what Candor read, so Candor did not overwrite it.
care-outcome-failed = Windows refused the change (code { $code }). Nothing was changed.
care-outcome-not-verified = Windows accepted the change, but Candor could not read it back (code { $code }). Check this item; the next run or undo settles its record.
care-outcome-not-verified-no-code = Windows accepted the change, but the value read back is not the one written. Check this item; the next run or undo settles its record.
care-outcome-uninstaller-failed = The uninstaller ended with exit code { $code }. The program may be partly removed; check Settings > Apps.
care-outcome-tool-failed = The Windows tool ended with exit code { $code }. It may have done part of its work.
care-outcome-stopped = Not run or not recorded: the run stopped because Candor could not store a record. Check this item.
care-outcome-failed-no-code = The change did not take effect.
care-outcome-needs-admin = Not changed: this needs the administrator helper, which you did not allow for this run.
care-outcome-refused-machine-scope = Not changed: this entry is for all users. Change it in Settings, Apps, Startup.
care-outcome-refused-unknown-value = Not changed: Candor does not recognize this entry's startup setting.
care-outcome-refused-not-in-catalogue = Not run: the command is not one Candor may run.
care-outcome-skipped-no-restore-point = Skipped: the restore point you asked for was not created.
care-outcome-not-measured = Skipped: free space could not be measured before the uninstall.
care-outcome-cancelled = Not run: the run was cancelled.
care-summary = { $done } of { $total } changes were made.
care-limitation-free-space = Free space before and after
care-limitation-no-before = no reading could be taken before the run, so no uninstaller ran
care-limitation-no-after = a volume could not be read after the run
care-limitation-no-record = the readings are incomplete, so the run has no history record
care-limitation-stopped = The run stopped early
care-limitation-run-record = The run's history record
