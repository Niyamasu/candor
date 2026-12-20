//! exFAT structures for recovery (part H.2.3, from the Microsoft exFAT specification): the
//! boot sector ([`boot`]) and directory entry sets ([`entry_set`]); an entry whose
//! `EntryType` bit 7 (InUse) is 0 is a recovery candidate.

pub mod boot;
pub mod entry_set;
