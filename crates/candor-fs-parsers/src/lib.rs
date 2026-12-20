//! Pure, bounds-checked parsers of on-disk structures.
//!
//! This crate reads untrusted bytes, so it makes no OS calls, forbids unsafe code and is fuzzed
//! without a disk (see `fuzz/`). Phase 1 parses Windows shortcut (`.lnk`) files. Phase 3 adds
//! the registry and IOCTL formats of parts D, E and F: `StartupApproved` values
//! ([`startup_approved`]), command lines ([`command_line`]), UserAssist ([`userassist`]),
//! browser extension JSON ([`browser_ext`]), the NVMe health log ([`nvme_health`]), the ATA
//! S.M.A.R.T. tables ([`ata_smart`]) and `BATTERY_INFORMATION` ([`battery`]), all failing with
//! [`format_error::FormatError`]. Later phases add the NTFS MFT, exFAT, FAT32, Recycle Bin `$I`
//! records and file signatures.
//!
//! Phase 4 (part H.2) adds the read-only [`block::BlockSource`] every recovery parser reads
//! through, [`extent::ByteExtent`], NTFS ([`ntfs`], wrapping the `mft` crate), FAT32 ([`fat`]),
//! exFAT ([`exfat`]), Recycle Bin `$I` records ([`recycle`]) and the carving validators
//! ([`carve`]).

#![forbid(unsafe_code)]

pub mod ata_smart;
pub mod battery;
pub mod block;
pub mod browser_ext;
pub mod carve;
pub mod command_line;
pub mod exfat;
pub mod extent;
pub mod fat;
pub mod format_error;
pub mod lnk;
pub mod ntfs;
pub mod nvme_health;
pub mod recycle;
pub mod startup_approved;
pub mod userassist;

pub use format_error::FormatError;
