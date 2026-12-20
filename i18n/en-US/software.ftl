# Installed software (part E). The core-software-disks builder fills this file.

software-title = Installed programs
software-last-use-unknown = Unknown
software-last-use-approximate = Last seen used (approximate, UserAssist)
software-last-use-note = Last use comes from UserAssist, which is weak evidence: Windows 10 and later record entries without a run and do not count command-line starts. Candor never recommends an uninstall on last use alone.
software-reported-size = Reported by installer
software-reported-size-unit = Size as reported by the installer, read as kibibytes (the unit is not documented; unverified)
software-measured-size = Measured
software-measured-size-unknown = Not measured
software-install-date-last-servicing = Last servicing (Windows Installer rewrites this date on repair and patch)
software-install-date-installed = Installed
software-source-msi = The Windows Installer product list could not be read.
software-source-uninstall = An Uninstall registry key could not be read.
software-source-appx = The app package list could not be read.
software-source-user-assist = The UserAssist values could not be read, so last use is Unknown.
software-user-assist-unreadable = { $count } UserAssist values could not be decoded.
software-user-assist-unreadable-why = Their data does not have the expected layout; those entries count as no evidence.
software-uninstall-reason = Starts the uninstaller that { $name } registered. It may show its own prompts. You chose this program; Candor does not recommend uninstalls.
software-uninstall-not-started = Candor does not start an uninstaller for { $name }.
software-uninstall-use-settings = This is an app package: open Settings > Apps > Installed apps to remove it.
software-uninstall-blocked = { $reason ->
    [unparsed] The uninstall command could not be read.
    [not-absolute] The uninstall program is not a full path.
    [script-host] The uninstall command runs a script host or shell, which Candor never starts.
   *[no-command] The program records no uninstall command.
}
software-error-cancelled = The software inventory was cancelled.
software-error-unknown-program = The program { $id } is not in the inventory.
software-error-measure = A program folder could not be measured.
software-leftover-reason = No installed program claims this folder (Review; it goes to quarantine and can be restored).
software-leftover-reason-needs-helper = No installed program claims this folder. It is under a machine-wide folder, so it is listed for review only.
software-leftovers-processes-unknown = The running programs could not be listed, so no folder is reported as a leftover.
software-leftovers-root-unreadable = { $root ->
    [program-files] A Program Files folder could not be listed.
    [program-data] The ProgramData folder could not be listed.
    [roaming-app-data] The roaming AppData folder could not be listed.
   *[local-app-data] The local AppData folder could not be listed.
}
software-leftovers-helper-what = Leftover folders under Program Files and ProgramData are listed but not removed.
software-leftovers-helper-why = Those folders are writable only by administrators, and quarantining them needs the elevated helper, which this version does not offer for leftovers.
