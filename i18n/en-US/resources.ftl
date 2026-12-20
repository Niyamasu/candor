# Live resources text: memory reconciliation lines, application groups, the "keeps growing"
# flag and plain-language explanations. Ids start with "resources-".

## Reconciliation lines: each has a label and an explanation.

resources-line-available = Available (standby, free and zero lists)
resources-line-available-explain = Memory Windows can hand out at once. Microsoft: "Standby pages are essentially cache", so a small free list is normal.
resources-line-modified = Modified page list
resources-line-modified-explain = Pages removed from working sets that must be written to disk before they can be reused.
resources-line-process-private = Process private working sets
resources-line-process-private-explain = Pages each process alone uses. Shared pages are left out, because they sit in every process that maps them.
resources-line-compressed = Compressed memory store
resources-line-compressed-explain = Pages Windows compressed instead of writing them to disk; they live in the Memory Compression process.
resources-line-kernel-pools = Kernel pools (paged and non-paged)
resources-line-kernel-pools-explain = Memory the Windows kernel and drivers allocated for themselves and that is in physical memory now (the resident paged pool plus the non-paged pool); it belongs to no process.
resources-line-not-attributed = Not attributed to a process
resources-line-not-attributed-explain = The total minus every line above: shared pages, the system working set, driver-locked and hardware-reserved memory. Splitting it needs administrator rights.

## Notes under the reconciliation.

resources-why-sum-differs = Adding up the processes' memory never gives the total: shared pages appear in every process that maps them, and pools and the system cache belong to no process. Candor adds private working sets only, so the lines above sum exactly to the total.
resources-commit-vs-physical = Committed memory: { $commit } bytes of a { $limit } byte limit. Commit is charged when memory is allocated; physical memory only when its pages are touched, so the two are shown apart.
resources-available-split = Of the available memory, { $standby } bytes are standby cache and { $free } bytes are free or zeroed.
resources-gap-modified-unreadable = The modified page list could not be read; its pages are counted as not attributed.
resources-gap-private-missing = { $count ->
    [one] One process had no readable private working set; its pages are counted as not attributed.
   *[other] { $count } processes had no readable private working set; their pages are counted as not attributed.
}
resources-gap-compressed-not-found = No Memory Compression process was listed; compressed pages, if any, are counted as not attributed.
resources-gap-compressed-unreadable = The Memory Compression process could not be read; its pages are counted as not attributed.
resources-reconcile-overflow = The memory readings overflowed while adding the { $line } line; they look corrupt.
resources-reconcile-over-attributed = The measured memory lines add up to { $attributed } bytes, more than the { $total } bytes of physical memory, so no remainder can be shown.
resources-gap-paged-resident-unreadable = The resident part of the paged kernel pool could not be read; the pools line uses its committed size, which can include paged-out memory.

## Application groups.

resources-group-services = { $count ->
    [one] Runs the service { $services }.
   *[other] Runs { $count } services: { $services }.
}
resources-group-shared-host = Several services share this process; Windows does not report memory per service, so the group shows their combined use.
resources-group-package = The packaged app { $package } ({ $count } processes).
resources-group-tree = { $image } and { $children ->
    [one] one child process
   *[other] { $children } child processes
} running the same program.
resources-group-single = { $image } on its own.

## The "keeps growing" flag.

resources-trend-keeps-growing = Memory kept growing for { $minutes } minutes (about { $rate } MB/min). Growth can also be a cache filling up.
resources-trend-not-enough-samples = Not enough samples yet to judge growth ({ $samples } of { $needed }).
resources-trend-no-steady-growth = No steady memory growth.
resources-trend-below-minimum = Memory grew slowly over { $minutes } minutes (about { $rate } MB/min), below the size worth flagging.

## Other counters.

resources-gpu-unparsed-rows = { $count ->
    [one] One GPU counter row had an unknown name and was left out.
   *[other] { $count } GPU counter rows had unknown names and were left out.
}
resources-io-all-kinds = I/O counts every kind of input and output (files, devices, pipes and network), not only disk.
