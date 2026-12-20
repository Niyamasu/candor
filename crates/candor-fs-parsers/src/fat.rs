//! FAT32 structures for recovery (part H.2.3): the boot sector ([`boot`]) and directory
//! entries with long-file-name entries ([`dir_entry`]); a deleted entry's first name byte is
//! 0xE5.

pub mod boot;
pub mod dir_entry;
