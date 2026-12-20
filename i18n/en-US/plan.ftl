# Cleanup plan, dry run and confirmation text. Ids start with "plan-".

plan-error-rules = A cleanup rule file is not valid, so no plan was made.
plan-error-hash-mismatch = The plan changed after you reviewed it (you confirmed { $presented }, the plan is now { $actual }). Nothing was changed; review the new plan.
plan-error-unknown-item = Item { $item } is not in this plan.
plan-error-not-selectable = Item { $item } is shown for information only and cannot be cleaned.
plan-error-bad-hash-text = The plan code must be the 64 characters shown with the plan.
plan-error-encode = The plan could not be written out.
plan-error-exclusions = The exclusion list is not valid; nothing was changed.
plan-error-cancelled = Planning was cancelled; nothing was changed.
plan-error-glob = Rule { $rule } has a file pattern that is not valid ({ $pattern }), so no plan was made.

## Why a candidate is excluded by the exclusion list.
plan-excluded-rule = The rule is on your exclusion list.
plan-excluded-file-key = This file is on your exclusion list.
plan-excluded-path = This path is on your exclusion list.
plan-excluded-unplaceable-path = The path is in a form that cannot be checked against your exclusion list, so it is left alone.

## Protected areas (never cleaned by file actions).
plan-protected-windows = Inside the Windows folder, which only Windows' own tools may clean.
plan-protected-program-files = Inside Program Files, where installed programs live.
plan-protected-program-data = Inside ProgramData, which programs share.
plan-protected-volume-root = A drive's top folder itself.
plan-protected-system-volume-information = Inside System Volume Information, which Windows keeps for restore points.
plan-protected-recycle-bin = Inside the Recycle Bin folder, which is emptied only through Windows.
plan-protected-system-file = The page, hibernation or swap file, which Windows manages.
plan-protected-other-user-profile = Inside another user's profile.
plan-protected-unplaceable-path = The path is in a form that cannot be checked, so it is left alone.

## Why a candidate did not become a plan line.
plan-skip-excluded = On your exclusion list.
plan-skip-protected = In a protected area.
plan-skip-in-use = Another program has it open.
plan-skip-cloud-placeholder = Stored in the cloud only (not fully on this PC); never downloaded or touched.
plan-skip-reparse-point = A link to another place; links are never followed.
plan-skip-extra-hard-links = The file has other names (hard links) outside this plan, so removing this one would free nothing.
plan-skip-process-running = A program the rule needs closed is running (or the running programs could not be listed).
plan-skip-unreadable = Could not be read completely; see the limitations.
plan-skip-changed-since-plan = Changed after you confirmed the plan.
plan-skip-no-recycle-bin = This drive has no Recycle Bin, so recycling would delete for good.

## Why an item is proposed.
plan-reason-file = Matched by rule { $rule }.
plan-reason-old-file = Not changed for { $days } days; matched by rule { $rule }.
plan-reason-folder = Whole folder matched by rule { $rule }.
plan-reason-old-folder = Nothing in this folder changed for { $days } days; matched by rule { $rule }.
plan-reason-build-folder = Build output next to a project file ({ $marker }); the next build makes it again. Rule { $rule }.
plan-reason-os-mechanism = Cleaned only by Windows' own tool (about { $bytes } bytes measured); rule { $rule }.
plan-reason-report-only = Shown for information only; Candor does not clean it (rule { $rule }).

## Limitations of a plan.
plan-limitation-root-unresolved = Rule { $rule } could not find its folder { $root }.
plan-limitation-env-not-set = The environment variable { $name } is not set.
plan-limitation-env-not-absolute = The environment variable { $name } does not hold a full path.
plan-limitation-root-bad-form = { $root } is not a valid rule folder.
plan-limitation-folder-unreadable = The folder { $path } could not be read.
plan-limitation-entries-unreadable = { $count } entries in { $path } could not be read.
plan-limitation-root-through-link = Rule { $rule } was not run in { $path }.
plan-limitation-root-through-link-why = The folder is a link to another place, and links are never followed.
plan-limitation-root-unchecked = Rule { $rule } could not check its folder { $path }.
plan-limitation-sync-unknown = Candor could not tell whether { $path } is synced to the cloud, so its items are not pre-selected.
plan-limitation-in-use-unknown = Candor could not tell whether { $path } is in use, so it is left alone.
plan-limitation-processes-unknown = The running programs could not be listed, so rules that need a program closed were skipped.
plan-limitation-overlap = An item of rule { $rule } ({ $path }) overlaps an earlier line and was left out.
plan-limitation-overlap-why = Each file is handled by one plan line only.
plan-limitation-program-unresolved = Rule { $rule } could not locate its Windows tool.

## Warnings and notes.
plan-cloud-warning = This file is in a folder synced by { $provider }. Deleting it here also deletes it from the cloud and from your other devices. Candor's quarantine keeps only this PC's copy.
plan-quarantine-same-volume-note = { $bytes } bytes go to quarantine on the same drive: 0 bytes are freed until you purge the quarantine.

## Risk levels and actions.
plan-risk-safe = Safe
plan-risk-review = Review
plan-risk-advanced = Advanced
plan-action-recycle = Recycle Bin
plan-action-quarantine = Quarantine
plan-action-permanent-delete = Delete permanently
plan-action-os-mechanism = Windows tool
plan-action-report-only = Report only

## The plan report.
plan-report-title = Cleanup plan (dry run)
plan-report-summary = Plan { $plan }, { $items } items. Plan code: { $hash }
plan-report-items-heading = Items
plan-report-column-item = Item
plan-report-column-risk = Risk
plan-report-column-action = Action
plan-report-column-size = Bytes
plan-report-column-selected = Pre-selected
plan-report-column-path = Path
plan-report-column-reason = Reason
plan-report-column-rule = Rule
plan-report-selected-yes = yes
plan-report-selected-no = no
plan-report-none = None.
plan-report-commands-heading = Windows tools
plan-report-command = Item { $item } runs: { $command }
plan-report-dry-run-command = Its analysis (dry run) runs: { $command }
plan-report-needs-admin = It needs administrator rights; Candor asks only for this step and says why.
plan-report-warnings-heading = Cloud-synced items
plan-report-skipped-heading = Not included
plan-report-totals-heading = Totals
plan-report-total-line = { $risk }: { $items } items, { $bytes } bytes
plan-report-limitations-heading = What could not be checked
