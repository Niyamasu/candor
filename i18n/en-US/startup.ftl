# Startup and background load (part D). Every id used by candor-core's startup module lives
# here; ids start with "startup-".

startup-title = Programs and services that start with Windows
startup-list-may-be-incomplete = The service list may be incomplete: Windows hides services that refuse status queries.
startup-list-incomplete-why = Windows leaves out services whose security settings refuse a status query from this account.

## Kinds

startup-kind-run = Run (registry)
startup-kind-run-once = RunOnce (registry, runs once)
startup-kind-startup-folder = Startup folder
startup-kind-task = Scheduled task
startup-kind-service = Service
startup-kind-browser-extension = Browser extension

## Publisher (signature only; Candor never calls a program malicious)

startup-publisher-signed = Signed by { $signer } (revocation not checked)
startup-publisher-signed-unnamed = Signed (revocation not checked)
startup-publisher-not-signed = Not signed
startup-publisher-not-trusted = Signed, but Windows does not trust the signature (code { $code })
startup-publisher-not-checked = Signature not checked
startup-publisher-not-applicable = No program of its own
startup-publisher-reason-no-path = The program's full path is not known, so its signature was not read.
startup-publisher-reason-network = The program is on a network share; Candor does not open network files to read signatures.

## Plan reasons

startup-reason-disable = Stop { $name } from starting with Windows. You can turn it back on or undo the change later.
startup-reason-enable = Let { $name } start with Windows again.
startup-reason-undo = Put back the setting Candor changed for { $name }.

## Reported only

startup-report-only-machine-scope = This entry starts for every user. Candor only reports it, because Windows offers no documented way to switch it off from here.
startup-how-settings-startup-apps = Open Settings > Apps > Startup (ms-settings:startupapps) and switch it there.
startup-report-only-run-once = RunOnce entries run a single time and Windows removes them afterwards; there is nothing to switch off.
startup-report-only-unknown-state = Its on/off value has a format Candor does not know, so Candor does not change it.
startup-report-only-no-slot = Candor does not know where Windows keeps the on/off value of this entry.
startup-report-only-driver = This is a driver Windows needs while starting; Candor never changes it.
startup-report-only-extension = Browser extensions are changed only in the browser itself; Candor never edits browser files.
startup-how-extension-chrome = In Chrome, open chrome://extensions to turn it off or remove it.
startup-how-extension-edge = In Edge, open edge://extensions to turn it off or remove it.
startup-how-extension-firefox = In Firefox, open about:addons to turn it off or remove it.

## Notes

startup-note-hidden-task = This task is marked hidden in Task Scheduler.
startup-note-command-unparsed = The command line could not be split into a program and its arguments.
startup-note-shortcut-unreadable = The shortcut could not be read, so its target is not shown.

## Limitations

startup-limit-source-unreadable = Startup entries from { $source } could not be read.
startup-limit-entries-unreadable = No Run, RunOnce or Startup-folder entry could be read.
startup-limit-services-unreadable = The service list could not be read.
startup-limit-service-config = The start settings of { $count } services could not be read.
startup-limit-refused-why = Windows refused the query for this account.
startup-limit-tasks-unreadable = The scheduled task list could not be read.
startup-limit-task-folders = { $count } scheduled task folders could not be read.
startup-limit-extensions-unreadable = Browser profiles could not be listed.
startup-limit-browser-file = A { $browser } profile file could not be understood, so some extensions may be missing.
startup-limit-browser-file-why = The file's content was not in the format Candor expects.
startup-limit-boot-events = Boot-time history and the items that slowed startup.

## Plan and undo limitations

startup-plan-unknown-item = { $item } is no longer in the startup list.
startup-plan-unknown-item-why = The list changed since it was read; read it again and choose again.
startup-plan-report-only = { $name } is reported only and is not part of the plan.
startup-plan-already = { $name } is already in the requested state.
startup-plan-already-why = There is nothing to change.
startup-undo-drifted = { $name } was changed by something else after Candor changed it.
startup-undo-drifted-why = Candor never overwrites a value it did not write last; change it yourself if needed.
startup-undo-not-reversible = { $name } cannot be undone by Candor.
startup-undo-not-reversible-why = Uninstalls and maintenance runs have no previous value to put back.
startup-undo-superseded = An older change of { $name } is covered by a newer one.
startup-undo-superseded-why = Only the newest change of a setting is undone.
startup-undo-not-applied = Change { $id } ({ $name }) is { $status ->
        [pending] not settled yet (Candor could not read its value back)
        [failed] a change that did not take effect
        [drifted] a change whose value was changed by something else
        [undone] already undone
       *[other] not applied
    }, so there is nothing to undo.
startup-undo-not-applied-why = Only changes Candor made and checked can be undone; their value is put back exactly.
startup-undo-read-failed = The current value of { $name } could not be read, so it is not undone.
startup-undo-machine-scope = { $name } is an every-user value, which Candor never writes.

## Boot-time comparison

startup-boot-not-enough = Not enough boots to compare: { $before } before and { $after } after the change; { $needed } are needed on each side.
startup-boot-no-change = No measurable change: the typical boot took { $before_ms } ms before and { $after_ms } ms after (differences up to { $threshold_ms } ms are normal variation). For a detailed trace, use Windows Performance Recorder from the Windows ADK.
startup-boot-changed = The typical boot took { $before_ms } ms before and { $after_ms } ms after the change ({ $difference_ms } ms; differences up to { $threshold_ms } ms are normal variation).
