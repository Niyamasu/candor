# Quarantine, restore and purge text. Ids start with "quarantine-".

quarantine-frees-nothing-until-purge = Items quarantined on the same disk free no space until the quarantine is purged.
quarantine-purge-confirm = Purging deletes { $items } quarantined items for good and frees about { $bytes } bytes. This cannot be undone.
quarantine-retention-offer = Quarantine session { $session } is older than { $days } days and holds { $items } items ({ $bytes } bytes). You can purge it; nothing is deleted unless you confirm.
quarantine-restore-needs-admin = { $path } was restored, but its owner or audit settings can only be written back with administrator rights.

quarantine-recovery-moved = Item { $item }: the move into the quarantine was finished.
quarantine-recovery-left-in-place = Item { $item }: left at its original place.
quarantine-recovery-restored = Item { $item }: put back at its original place.
quarantine-recovery-kept-in-store = Item { $item }: kept in the quarantine.
quarantine-recovery-purged = Item { $item }: the purge was finished.
quarantine-recovery-missing = Item { $item }: neither { $path } nor its quarantined copy exists any more.
quarantine-recovery-partial-copy = Item { $item }: an unfinished copy was left at { $path }; it was not deleted. Check it before you use it.
quarantine-recovery-failed = Item { $item }: the step could not be finished ({ $reason }); the quarantine record says where it is.

quarantine-error-journal = The quarantine record { $path } could not be read or written.
quarantine-error-corrupt-journal = The quarantine record { $path } is damaged at line { $line }.
quarantine-error-original-taken = { $path } exists again, so the file was not put back there. You can restore it as a copy.
quarantine-error-target-taken = { $path } already exists; choose another place for the copy.
quarantine-error-cross-volume = { $path } is on another drive than its quarantine folder.
quarantine-error-inside-store = { $path } is inside the quarantine folder itself.
quarantine-error-unsupported-path = { $path } is not a plain full path, so it was not touched.
quarantine-error-extra-hard-links = { $path } has other names (hard links) that are not in the plan, so it was not moved.
quarantine-error-cloud-only = { $path } is only in the cloud; it was not opened, so nothing was downloaded.
quarantine-error-changed = { $path } changed after the plan was confirmed, so it was not moved.
quarantine-error-verify-failed = { $path } was restored but does not match what was saved.
quarantine-error-folder-copy = { $path } is a folder; only files can be restored as a copy.
quarantine-error-unknown-session = There is no quarantine session { $session }.
quarantine-error-not-in-session = Item { $item } is not part of quarantine session { $session }.
quarantine-error-not-quarantined = Item { $item } of quarantine session { $session } is not in the quarantine now.
quarantine-error-no-open-session = No quarantine session is open.
quarantine-error-needs-recovery = Quarantine session { $session } was interrupted; resume it or roll it back first.
quarantine-error-purge-plan-changed = The quarantine changed after the purge list was shown; review the new list.
quarantine-error-cancelled = The quarantine step was cancelled; every item is where its record says.
