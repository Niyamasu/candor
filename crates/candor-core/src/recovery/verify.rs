//! Structure verification of recovered content through the carving validators.

use candor_fs_parsers::carve::{self, StructureCheck};

use crate::recovery::model::Verification;

/// The most bytes verification reads from a candidate.
pub const MAX_VERIFY_BYTES: u64 = carve::MAX_CARVE_BYTES as u64;

/// The verification of content that starts with `bytes` (the whole file, or its first
/// [`MAX_VERIFY_BYTES`]): NotCheckable when no validator matches its signature.
#[must_use]
pub fn verify_bytes(bytes: &[u8]) -> Verification {
    let Some(format) = carve::detect(bytes) else {
        return Verification::NotCheckable;
    }; // End of let-else format.

    match carve::validate(format, bytes) {
        StructureCheck::Valid { .. } => Verification::StructureValid,
        StructureCheck::Invalid { offset } => Verification::StructureInvalid { offset },
    } // End of match validate.
} // End of fn verify_bytes.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_content_is_not_checkable() {
        assert_eq!(verify_bytes(b"plain text"), Verification::NotCheckable);
        assert_eq!(verify_bytes(b""), Verification::NotCheckable);
    }
}
