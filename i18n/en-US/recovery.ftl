# File recovery (part H.2). Ids start with "recovery-". Each builder adds its ids only inside
# its own section below (one line per id); the integrate agent loads this file in the CLI.

## Errors (contract).
recovery-error-block = A read failed while { $step ->
        [detect-file-system] finding the file system
        [read-metadata] reading the file system's records
        [read-content] reading a file's content
        [check-allocation] checking which clusters are free
        [carve] searching free space for files
        [write-file] writing a recovered file
       *[other] scanning
    }. Nothing was changed on the source.
recovery-error-format = The { $structure ->
        [ntfs-boot-sector] NTFS boot sector
        [ntfs-mft-record] NTFS master file table
        [ntfs-bitmap] NTFS map of used clusters
        [fat-boot-sector] FAT32 boot sector
        [fat-table] FAT32 allocation table
        [fat-folder] FAT32 folder
        [exfat-boot-sector] exFAT boot sector
        [exfat-table] exFAT allocation table
        [exfat-bitmap] exFAT map of used clusters
       *[exfat-folder] exFAT folder
    } on the source is damaged or not supported. Nothing was changed on the source.
recovery-error-unknown-file-system = No NTFS, exFAT or FAT32 file system was found. Choose a deep scan of the whole source to search it for files by their content.
recovery-error-destination-same-volume = The destination is on the drive being recovered. Saving there could overwrite the very files you want back; choose a folder on another drive.
recovery-error-destination-same-disk = The destination is on another partition of the disk being recovered. Choose a folder on another disk.
recovery-error-plan-mismatch = The confirmation does not match this recovery list. Nothing was written.
recovery-error-unknown-candidate = Item { $id } is not in this recovery list. Nothing was written.
recovery-error-nothing-confirmed = No item was confirmed, so nothing was written.

## Scan limits (contract).
recovery-limit-candidates-capped-what = Only the first { $kept } found items are listed.
recovery-limit-candidates-capped-why = The scan found more items than Candor keeps in one list.

## Limits panel, Recycle Bin, plan, restore and report (recovery-flow builder).
recovery-error-plan-encode = The recovery list could not be prepared for confirmation. Nothing was written.
recovery-error-name-exhausted = Every numbered name for this file is already taken in the destination folder. Nothing was overwritten.
recovery-error-shadow-unavailable = The shadow copy holding this file is no longer available.
recovery-error-source-not-open = The source of this file is not open, so it could not be read.
recovery-error-metrics-encode = The recovery measurements could not be read or written as JSON.
recovery-error-metrics-write = The recovery measurements file could not be written.
recovery-error-source-changed = The source of this recovery list changed since the scan (the plan file was edited, or the image file was replaced or changed). Nothing was written; scan the source again.
recovery-error-content-cut-short = Only { $streamed } of the file's { $expected } bytes could be located, so the copy would be incomplete; it was stopped and the partial file is reported.
recovery-limit-overwrite = Deleted files whose space was already reused cannot be read back.
recovery-limit-overwrite-why = Every new file written to this drive can reuse the space of a deleted one, especially on a solid-state drive.
recovery-limit-overwrite-how = Stop using the drive now; for the best chance, make an image of it first and scan the image.
recovery-limit-trim-on = This is a solid-state drive and TRIM is on, so deleted files are likely already erased.
recovery-limit-trim-unknown = Candor could not tell whether this drive erases deleted files (TRIM).
recovery-limit-trim-off = This drive does not erase deleted files right away (no TRIM), so their data stays until it is reused.
recovery-limit-trim-why = After TRIM, a solid-state drive usually reads freed space back as zeroes; such files are marked "likely trimmed".
recovery-limit-image-source = The source is an image file; what it holds is what the drive held when the image was made.
recovery-limit-image-source-why = Candor cannot know whether the drive had already erased freed space before the image was made.
recovery-limit-bitlocker = BitLocker protects this volume.
recovery-limit-bitlocker-why = Candor reads the unlocked volume, which gives readable data; a raw image of the encrypted disk would only hold ciphertext.
recovery-limit-encrypted-compressed = Files encrypted with EFS or compressed by NTFS are listed but not decoded.
recovery-limit-encrypted-compressed-why = Candor does not decode EFS encryption or NTFS compression; such files are marked unrecoverable with that reason.
recovery-limit-secure-delete = Files removed by a secure-deletion tool cannot be recovered.
recovery-limit-secure-delete-why = Their data was overwritten on purpose.
recovery-limit-fragmentation = A deep scan recovers whole files only when they were stored in one piece.
recovery-limit-fragmentation-why = A file stored in several pieces is cut at the first cluster that belongs to something else, and the check reports where.
recovery-limit-fat32-chain = On FAT32, only deleted files stored in one piece come back whole.
recovery-limit-fat32-chain-why = FAT32 erases the list of a deleted file's clusters, so Candor assumes they were contiguous.
recovery-limit-refs = ReFS volumes are not supported.
recovery-limit-refs-why = There is no public description of how ReFS stores files on disk.
recovery-limit-unknown-file-system = No NTFS, exFAT or FAT32 file system was recognized; only a deep scan can search this source.
recovery-limit-unknown-file-system-why = Names, folders and dates come from the file system, so a deep scan finds files by content only.
recovery-limit-live-system = This is the drive Windows is running from.
recovery-limit-live-system-why = Windows keeps writing to it while Candor reads, which can overwrite deleted files during the scan.
recovery-limit-image-first-how = Make an image of the drive on another disk first (candor recover image), then scan the image.
recovery-limit-recycle-other-user = The Recycle Bin of user { $sid } on { $drive } belongs to another user.
recovery-limit-recycle-damaged-record = A Recycle Bin record ({ $path }) is damaged and was not read.
recovery-limit-recycle-damaged-record-why = The record is not in a format Candor knows; nothing was changed.
recovery-limit-recycle-folders = { $count } deleted folders are in the Recycle Bin.
recovery-limit-recycle-folders-why = Candor copies files; folders are put back in their original place by the Recycle Bin itself.
recovery-limit-recycle-folders-how = Open the Recycle Bin, select the folder and choose Restore.
recovery-limit-recycle-listing-issue-why = Part of the Recycle Bin could not be listed, so some deleted files may be missing from the list.
recovery-report-title = File recovery report
recovery-report-plan = Recovery list { $plan }, confirmed with hash { $hash }.
recovery-report-source = Source: { $source }
recovery-report-destination = Destination folder: { $folder }
recovery-report-items-heading = Confirmed files
recovery-report-columns = | Item | Path | Size (bytes) | Condition | Verification | Destination | Result |
recovery-report-condition = { $condition ->
        [intact] Intact
        [partial] Partly overwritten ({ $reason ->
            [some-zeroed] some parts read as zeroes
            [runs-end-early] the end of the file could not be located
           *[some-reused] some parts reused
        })
       *[unrecoverable] Unrecoverable ({ $reason ->
            [likely-trimmed] likely trimmed
            [no-runlist] no data location left
            [compressed] compressed
            [encrypted] encrypted
           *[all-reused] all parts reused
        })
    }
recovery-report-verification = { $verification ->
        [valid] Structure checked and valid
        [invalid] Structure damaged at byte { $offset }
        [not-checked] Not checked
       *[not-checkable] Not checkable (intact by allocation, content not verified)
    }
recovery-report-outcome = { $outcome ->
        [written] Written to { $path } (SHA-256 { $sha256 })
        [skipped-unreadable] Skipped: no readable data
        [skipped-cancelled] Skipped: cancelled
       *[failed] Failed; a partial file may be at { $path }
    }
recovery-report-totals = Written: { $written }, skipped: { $skipped }, failed: { $failed }; { $bytes } bytes written (measured).
recovery-report-limitations-heading = Limits and things Candor could not do
recovery-report-audit-head = Audit log head: record { $seq }, hash { $hash }.

## NTFS scanner (ntfs builder).
recovery-ntfs-limit-evidence-what = Files whose MFT record was already reused are not listed.
recovery-ntfs-limit-evidence-why = This version of Candor reads only the MFT records themselves. It does not yet search the change journal ($UsnJrnl), the log file ($LogFile) or the slack space of folder indexes ($I30), which can still hold the names and deletion dates of such files.
recovery-ntfs-limit-damaged-what = { $count } MFT records could not be read and were skipped.
recovery-ntfs-limit-damaged-why = Their structure is damaged (an interrupted write, or a record Windows marked as bad), so the files they described cannot be listed.
recovery-ntfs-limit-continued-what = For { $count } found items, only the first part of the content could be located.
recovery-ntfs-limit-continued-why = These files were split into so many pieces that NTFS stored the rest of their location list in extra MFT records, which this version of Candor does not follow yet. Recovering them gives a shorter file.

## exFAT and FAT32 scanners (fat-exfat builder).
recovery-fat-limit-truncated-what = { $count } folders were not fully read.
recovery-fat-limit-truncated-why = A folder was nested too deeply, was too large, pointed back at a folder already read, or came after the scan reached its limit on entries. Deleted files listed only in the unread part are not shown.
recovery-fat-limit-damaged-what = { $count } folders could not be read and were skipped.
recovery-fat-limit-damaged-why = Their entries are damaged, they point outside the volume, or a deleted folder's space was already reused, so the files they listed cannot be shown.
recovery-fat-limit-guessed-what = For { $count } found FAT32 files, the start of the content was chosen by its file type signature.
recovery-fat-limit-guessed-why = Windows may clear the upper half of a deleted FAT32 file's first cluster number. Candor tries each free location and keeps the one whose content starts like a known file type. This behaviour comes from a practitioner report, not from Microsoft.
recovery-fat-limit-unresolved-what = For { $count } found FAT32 files, where the content starts could not be worked out.
recovery-fat-limit-unresolved-why = The upper half of the first cluster number was cleared and no free location starts like a known file type, so Candor used the lower half as recorded. The content of these files may belong to another file; check each one after restoring it.
recovery-exfat-limit-assumed-what = For { $count } found exFAT files, the content is read as one continuous piece.
recovery-exfat-limit-assumed-why = exFAT keeps the cluster list of such a file only in the allocation table, which deletion clears. A file that was stored in several pieces comes back mixed with other data, and the structure check reports where.

## Deep scan (carve builder).
recovery-carve-format = { $format ->
        [jpeg] JPEG image
        [png] PNG image
        [zip] ZIP archive or Office document
        [pdf] PDF document
       *[mp4] MP4 or MOV video
    }
recovery-carve-note-truncated = Only the first { $at } bytes were found in one piece: the rest of the file was not in the next free space (or passed the 64 MiB limit), so the recovered copy is incomplete.

## Elevated block reads, shadow copies, volume checks (windows-recovery builder).
recovery-target-refused = Candor refused the recovery target: { $reason ->
        [not-volume-guid-path] a live volume must be named by its volume GUID path (\\?\Volume{"{"}...{"}"}\)
        [not-local-path] the path must be a full path on a local drive (no network path, device path or "..")
        [not-virtual-disk-file] the image must be a .vhd or .vhdx file
        [image-missing] the image file does not exist or is not a file
        [destination-exists] something already has the destination's name, and Candor never replaces a file
        [destination-folder-missing] the destination folder does not exist
        [destination-on-source-volume] the destination is on the drive being recovered from, which could overwrite the deleted data
       *[destination-volume-unknown] the destination drive could not be identified, so it cannot be shown to be a different drive
    }. Nothing was opened or changed.
recovery-elevation-block-reads-operation = Read { $source } sector by sector, read-only, through the administrator helper
recovery-elevation-block-reads-why = Windows lets only administrators read a whole drive or attach a disk image. The helper only reads blocks and sends them to Candor; it never writes to the drive, and the deleted files are found and checked without administrator rights.
recovery-recycle-restore-exists = { $path } already exists, so the Recycle Bin item was not put back (Candor never replaces a file).
recovery-recycle-restore-changed = The Recycle Bin item for { $path } changed or is gone since the list was made; nothing was restored.

## Fast MFT scan (mft-fast-scan builder).
recovery-mft-notice-operation = Fast scan of { $volume } through its master file table (MFT)
recovery-mft-notice-reason = Windows lets only administrators read a volume's master file table directly. Candor asks for administrator rights for this one read-only scan; the helper sends back names, sizes and dates only, never file contents. Without it, Candor uses the normal folder-by-folder scan.
recovery-mft-snapshot-what = These results are a snapshot of the master file table.
recovery-mft-snapshot-why = Windows writes recent changes to the master file table a little later, so files created, changed or deleted in the last moments may not show yet.
recovery-mft-snapshot-how = Before any action, Candor checks each file again through the normal file system. Run the normal scan for live numbers.
recovery-mft-orphans-what = { $count } names could not be placed in a folder and are not counted.
recovery-mft-orphans-why = Their parent folder record was missing, reused or damaged when the master file table was read.
