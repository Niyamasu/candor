# Storage analysis text: totals, largest items, old files, duplicates, empty folders,
# broken shortcuts and scan issues. Ids start with "storage-".

## Scan issues: one path that could not be read completely. $path is the full path.

storage-issue-access-denied = Access denied: { $path }
storage-issue-sharing-violation = In use by another program: { $path }
storage-issue-not-found = No longer there: { $path }
storage-issue-path-too-long = Path too long to read: { $path }
storage-issue-cloud-not-expanded = Cloud file not downloaded, so not read: { $path }
storage-issue-reparse-not-followed = Link or junction not followed: { $path }
storage-issue-last-access-not-suppressed = Listed without last-access protection (you may not change its attributes), so Windows may have updated its last-access time: { $path }
storage-issue-changed-since-scan = Changed since the scan, so skipped: { $path }
storage-issue-other = Could not be read: { $path }

## Shortcut states.

storage-shortcut-valid = The target exists.
storage-shortcut-broken = Broken: the target is missing from a connected local drive.
storage-shortcut-no-target = Points at a shell item, not a file path.
storage-shortcut-inexact-target = The target path could not be decoded exactly, so it was not checked.
storage-shortcut-volume-not-mounted = The target's drive is not connected, so it was not checked.
storage-shortcut-not-fixed-local = The target is on a network or removable drive, so it was not checked.
storage-shortcut-undetermined = The target could not be checked.
storage-shortcut-unparseable = Not a valid shortcut file.
storage-shortcut-unreadable = The shortcut file could not be read.
storage-shortcut-cloud-only = A cloud-only shortcut; reading it would download it.
