# Disk health and maintenance (part F). The core-software-disks builder fills this file.

disks-title = Disks, battery and encryption
disks-no-battery = No battery
disks-health-not-available = Health not available through this connection (error { $code }).
disks-health-needs-admin = Needs administrator rights; Candor does not ask for them in this command.
disks-health-query-failed = A health query of drive { $drive } failed.
disks-nvme-percentage-used = Life used (the drive maker's estimate; can exceed 100%)
disks-nvme-available-spare = Available spare (percent of the spare capacity left)
disks-nvme-media-errors = Unrecovered data integrity errors
disks-source-drives = The physical drives could not be listed.
disks-source-volumes = The volumes could not be listed.
disks-source-battery = The battery could not be read.
disks-source-command = A Windows tool could not be started.
disks-source-free-space = The free space of a volume could not be read.
disks-trim-disabled-note = Windows does not send TRIM to drives (DisableDeleteNotify = 1). Candor reports this and does not change it; turning it on is your decision.
disks-trim-unknown-what = Whether Windows sends TRIM is unknown.
disks-trim-unknown-why = The fsutil output had no DisableDeleteNotify value Candor could read (localized or unexpected output).
disks-bitlocker-unknown-what = The BitLocker status is unknown (report only).
disks-bitlocker-unknown-why = { $reason ->
    [tool-failed] manage-bde ended with an error; it may need administrator rights, which Candor does not ask for here.
    [unrecognized] The manage-bde output was not in the English layout Candor reads (localized output).
   *[not-run] manage-bde could not be started.
}
disks-battery-wear = Wear: 1 - full charge capacity / designed capacity
disks-battery-wear-unknown = { $reason ->
    [zero-designed-capacity] Unknown: the designed capacity is 0.
    [unknown-capacity] Unknown: the battery does not report its capacity.
    [relative-units] Unknown: the battery reports relative units, not mWh.
   *[unreadable] Unknown: the battery information could not be read.
}
disks-trend-not-enough-data = Not enough samples for a trend yet; only the series is shown.
disks-trend-poor-fit = Free space does not change steadily enough for a forecast.
disks-trend-days-until-full = At this rate the volume is full in about { $days } days.
disks-maintenance-optimize-hdd = Optimize-Volume on { $volume }: analyze and defragment (the Windows default for a hard disk).
disks-maintenance-retrim-ssd = Optimize-Volume on { $volume }: re-trim (the Windows default for an SSD with TRIM; no defragmentation).
disks-maintenance-retrim-skipped = No re-trim is planned for { $volume }.
disks-maintenance-retrim-skipped-why = Windows is set not to send TRIM for this file system (fsutil DisableDeleteNotify = 1). Candor reports this setting and never changes it.
disks-maintenance-chkdsk-scan = chkdsk { $volume } /scan: an online NTFS scan, because the drive's health data shows errors.
disks-chkdsk-offline-what = Candor does not run { $command }.
disks-chkdsk-offline-why = A repair with /f or /r needs the volume locked; for the system volume Windows schedules it for the next restart. Run it yourself if the scan finds problems.
disks-error-cancelled = The disk report was cancelled.
