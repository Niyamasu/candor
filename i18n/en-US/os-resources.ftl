# Limitations raised by the Windows resources implementation (processes, totals, connections,
# GPU counters, services). Ids start with "os-resources-".

os-resources-private-ws-what = The private working set of each process comes from performance counters on this Windows build.
os-resources-private-ws-why = Reading it per process needs Windows 10 22H2 or Windows 11 22H2 with the September 2023 update or later.
os-resources-private-ws-how = Install the latest Windows updates.
os-resources-protected-what = CPU time and I/O counters are missing for the processes Candor cannot open.
os-resources-protected-why = Protected processes and some processes of other users refuse even the limited query right without administrator rights. They are still listed, and their memory comes from performance counters.
os-resources-network-bytes-what = Network bytes per process are not measured.
os-resources-network-bytes-why = Per-process byte counts need a kernel network trace, which needs administrator rights; default commands never start one. Connections are still listed per process.
os-resources-gpu-missing-what = GPU usage per process is not available.
os-resources-gpu-missing-why = This machine has no GPU performance counters; they need a WDDM 2.0 or later display driver.
os-resources-gpu-missing-how = Install the display driver from the GPU vendor.
os-resources-gpu-unreadable-why = The GPU performance counters exist but could not be read (status { $code }).
os-resources-memory-lists-what = Some memory list sizes (modified, standby, free and zero) are not available.
os-resources-memory-lists-why = The memory list performance counters are missing or unreadable on this machine.
os-resources-services-what = Services cannot be matched to their host processes.
os-resources-services-why = The service control manager refused to list the services.
os-resources-not-resource-what = The resource probe does not answer this capability.
os-resources-not-resource-why = It belongs to the storage reader; the resource probe answers process, memory, network, GPU and service capabilities.
