# Error text for OS and core errors. Ids start with "error-".
# Front ends render ToMessage::to_message() of an error; they never print its English Display.

error-os = { $operation ->
        [list-volumes] Listing the drives
        [read-volume] Reading a drive's properties
        [read-directory] Listing a folder
        [read-metadata] Reading an entry's properties
        [open-content] Opening a file
        [read-content] Reading a file
        [probe-path] Checking a path
        [list-processes] Listing the running programs
        [open-process] Opening a program for queries
        [query-memory] Reading a program's memory use
        [query-cpu-times] Reading a program's processor time
        [query-i-o-counters] Reading a program's disk and network activity
        [query-process-identity] Reading a program's path
        [list-connections] Listing network connections
        [read-gpu-counters] Reading graphics card counters
        [list-services] Listing services
        [read-system-totals] Reading the system's memory totals
        [set-priority] Lowering Candor's priority
        [apply-limits] Limiting Candor's own resource use
        [resolve-known-folder] Finding a standard folder
        [identify-file] Identifying a file
        [query-files-in-use] Checking which programs use a file
        [query-sync-root] Checking whether a folder is synced to the cloud
        [query-free-space] Reading a drive's free space
        [capture-metadata] Recording a file's permissions, streams and times
        [move-file] Moving a file
        [copy-file] Copying a file
        [apply-metadata] Restoring a file's permissions, attributes and times
        [delete-file] Deleting a file permanently
        [create-directory] Creating a folder
        [recycle-file] Sending a file to the Recycle Bin
        [query-recycle-bin] Reading the Recycle Bin's size
        [empty-recycle-bin] Emptying the Recycle Bin
        [run-command] Running a Windows tool
        [elevate] Starting the administrator helper
        [pipe-i-o] Talking to the administrator helper
        [list-startup-entries] Listing the programs that start with Windows
        [read-startup-approval] Reading a startup entry's on or off state
        [write-startup-approval] Turning a startup entry on or off
        [read-browser-profile] Reading a browser's extension list
        [read-boot-events] Reading the startup time history
        [read-service-config] Reading a service's start setting
        [change-service-config] Changing a service's start setting
        [list-tasks] Listing scheduled tasks
        [change-task] Turning a scheduled task on or off
        [register-task] Creating or removing a Candor task
        [verify-signature] Checking a program's signature
        [list-installed-software] Listing installed programs
        [read-user-assist] Reading when programs were last used
        [start-uninstaller] Starting a program's uninstaller
        [list-drives] Listing the disks
        [query-drive-health] Reading a disk's health
        [query-battery] Reading the battery's health
        [read-raw-volume] Reading a drive's raw sectors (read-only)
        [read-disk-image] Reading a disk image file
        [query-volume-identity] Finding which drive and disk a folder is on
        [list-recycle-bin] Listing the Recycle Bin's contents
        [restore-from-recycle-bin] Putting a file back from the Recycle Bin
        [list-shadow-copies] Listing the drive's shadow copies
        [copy-from-shadow-copy] Copying a file out of a shadow copy
        [attach-virtual-disk] Attaching a virtual disk read-only
        [write-recovered-file] Saving a recovered file
        [read-mft] Reading the drive's file table
        [open-browser-page] Opening the browser's clear-data page
        [clear-recent-documents] Clearing the recent documents list
        [clear-jump-lists] Clearing a program's Jump Lists
        [overwrite-file] Overwriting a file's content
       *[other] An operation
    } failed for { $target_kind ->
        [system] the system
       *[other] { $target }
    }: { $kind ->
        [access-denied] access was denied
        [sharing-violation] another program is using it
        [not-found] it was not found
        [path-too-long] the path is too long
        [cloud-file-not-downloaded] it is a cloud file that is not on this PC, and Candor does not download it
        [reparse-point-not-followed] it is a link, and Candor does not follow links
        [process-exited] the program has exited
        [not-supported] this Windows version or drive does not support it
        [needs-administrator-rights] it needs administrator rights
        [cancelled] it was cancelled
        [invalid-data] the data was not valid
        [last-access-time-not-protected] its last-access time could not be protected
       *[other] it failed
    }.
error-cancelled = The operation was cancelled.
error-tree = The scan could not record more entries.
error-invalid-config = The setting { $field } has a value Candor cannot use.
error-worker-failed = An internal error stopped a worker ({ $worker }). This is a bug in Candor; nothing was changed by it.
error-rules = A cleanup rule file is not valid, so no plan was made.
