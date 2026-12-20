//! NTFS structures for recovery (part H.2.3): the boot sector ([`boot`]), FILE records of
//! `$MFT` with their fixups, `$STANDARD_INFORMATION`, `$FILE_NAME` and `$DATA` attributes
//! ([`record`], wrapping the `mft` crate), and data runs ([`runlist`]).

pub mod boot;
pub mod record;
pub mod runlist;
