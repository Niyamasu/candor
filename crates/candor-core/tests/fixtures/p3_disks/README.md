# p3_disks fixtures

- `fsutil_this_machine.txt`: captured 2026-12-19 on the development PC (pt-BR Windows 11, standard user) with
  `fsutil behavior query DisableDeleteNotify` (exit 0); accented letters saved as `?`.
- `manage_bde_standard_user.txt`: captured the same day with `manage-bde -status` as a standard user
  (exit code -2147217405, 0x80041003, access denied: admin needed).
- `manage_bde_english_admin.txt`, `manage_bde_localized_admin.txt`, `fsutil_english_old.txt`, `fsutil_unexpected.txt`:
  synthetic, built from Microsoft's documented `manage-bde -status` layout (no elevated capture was made).
- `nvme_*.bin`: synthetic 512-byte NVMe SMART / health information log pages (field offsets per the NVMe base
  specification, as read by `candor_fs_parsers::nvme_health`).
- `battery_*.bin`: synthetic 36-byte `BATTERY_INFORMATION` structures.
