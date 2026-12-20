//! The ground-truth manifest of a recovery test image: per file its path, size, SHA-256,
//! extents, scenario and expected outcome. Serialized as JSON; the core harness
//! (`candor_core::recovery::harness`) reads the same shape.

use candor_fs_parsers::extent::ByteExtent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A recovery scenario of part H.2 "Tests".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    /// Small NTFS file with resident data, deleted.
    S1,
    /// Large contiguous file, deleted.
    S2,
    /// Fragmented file, deleted.
    S3,
    /// S2, then partly overwritten.
    S4,
    /// Freed clusters zeroed (TRIM-like).
    S5,
    /// Quick format after S2.
    S6,
    /// Shell delete to the Recycle Bin, and Shift+Delete.
    S7,
} // End of enum Scenario.

/// What the scan must report for a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpectedOutcome {
    /// Condition Intact.
    Intact,
    /// Condition PartiallyOverwritten.
    PartiallyOverwritten,
    /// Condition Unrecoverable.
    Unrecoverable,
    /// Found, with verification StructureInvalid.
    StructureInvalid,
    /// Only carving finds it.
    CarvingOnly,
    /// A `$I`/`$R` pair is found.
    InRecycleBin,
    /// Nothing is in the bin.
    NotInRecycleBin,
} // End of enum ExpectedOutcome.

/// One file of an image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TruthFile {
    /// The path inside the volume, `/`-separated, from the root.
    pub path: String,
    /// The size in bytes.
    pub size: u64,
    /// The SHA-256 of the original content, lowercase hex.
    pub sha256: String,
    /// Where the content was on the image before deletion.
    pub extents: Vec<ByteExtent>,
    /// The scenario that produced it.
    pub scenario: Scenario,
    /// What the scan must report.
    pub expected: ExpectedOutcome,
    /// True when the file was deleted (live files are controls).
    pub deleted: bool,
} // End of struct TruthFile.

/// The manifest of one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroundTruth {
    /// The image name.
    pub image: String,
    /// `ntfs`, `exfat` or `fat32`.
    pub file_system: String,
    /// True for images built by Candor's own model of deletion.
    pub synthetic: bool,
    /// Every file.
    pub files: Vec<TruthFile>,
} // End of struct GroundTruth.

/// An image in memory and its manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticImage {
    /// The image bytes.
    pub bytes: Vec<u8>,
    /// The ground truth.
    pub truth: GroundTruth,
} // End of struct SyntheticImage.

/// The SHA-256 of `bytes` as lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);

    digest.iter().map(|byte| format!("{byte:02x}")).collect()
} // End of fn sha256_hex.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_empty_input_is_the_known_value() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn manifest_round_trips_through_json() {
        let truth = GroundTruth {
            image: "fat32-s1".to_owned(),
            file_system: "fat32".to_owned(),
            synthetic: true,
            files: vec![TruthFile {
                path: "a/b.txt".to_owned(),
                size: 3,
                sha256: sha256_hex(b"abc"),
                extents: vec![ByteExtent::new(4096, 512)],
                scenario: Scenario::S1,
                expected: ExpectedOutcome::Intact,
                deleted: true,
            }],
        };
        let json = serde_json::to_string(&truth).unwrap();

        assert_eq!(serde_json::from_str::<GroundTruth>(&json).unwrap(), truth);
    }
}
