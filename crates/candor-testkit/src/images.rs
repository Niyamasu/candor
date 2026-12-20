//! Recovery test images (part H.2 tests), built in memory and never on a real drive:
//! synthetic FAT32 ([`fat32`], through the `fatfs` crate), synthetic exFAT ([`exfat`], deletion
//! simulated by clearing InUse; labelled "synthetic"), a minimal synthetic NTFS ([`ntfs`]) and
//! the ground-truth manifest every image carries ([`truth`]).

pub mod exfat;
pub mod fat32;
pub mod ntfs;
pub mod truth;

pub use truth::{ExpectedOutcome, GroundTruth, Scenario, SyntheticImage, TruthFile, sha256_hex};
