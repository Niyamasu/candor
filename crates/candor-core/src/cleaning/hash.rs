//! The plan hash: SHA-256 of the plan's canonical JSON (plan id plus every item).
//!
//! Canonical means: `serde_json` with sorted object keys (its default map is ordered), no
//! whitespace, paths serialized losslessly ([`super::wide_path`]). Any change to any item field
//! changes the hash, so what runs is exactly what the user confirmed.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::error::PlanError;
use super::plan::{CleanupPlan, PlanId, PlanItem};

/// A plan's SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PlanHash(pub [u8; 32]);

/// The hashed view of a plan.
#[derive(Serialize)]
struct HashedPlan<'a> {
    /// The plan id.
    id: &'a PlanId,
    /// Every item.
    items: &'a [PlanItem],
} // End of struct HashedPlan.

/// Hashes `plan`.
///
/// # Errors
///
/// [`PlanError::Encode`] when the plan cannot be encoded (a non-finite decimal message
/// argument).
pub fn plan_hash(plan: &CleanupPlan) -> Result<PlanHash, PlanError> {
    let view = HashedPlan {
        id: &plan.id,
        items: &plan.items,
    };
    let value: serde_json::Value = serde_json::to_value(&view).map_err(PlanError::encode)?;
    let canonical: Vec<u8> = serde_json::to_vec(&value).map_err(PlanError::encode)?;
    let digest: [u8; 32] = Sha256::digest(&canonical).into();

    Ok(PlanHash(digest))
} // End of fn plan_hash.

impl fmt::Display for PlanHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        } // End of for byte.

        Ok(())
    } // End of fn fmt.
} // End of impl fmt::Display for PlanHash.

impl FromStr for PlanHash {
    type Err = PlanError;

    /// Parses 64 hex digits (either case).
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let is_right_length = text.len() == 64;
        let mut bytes: [u8; 32] = [0; 32];

        if !is_right_length {
            return Err(PlanError::BadHashText);
        } // End of if not is_right_length.

        let (pairs, _rest): (&[[u8; 2]], &[u8]) = text.as_bytes().as_chunks::<2>();

        for (slot, pair) in bytes.iter_mut().zip(pairs) {
            let pair_text: &str =
                std::str::from_utf8(pair.as_slice()).map_err(|_| PlanError::BadHashText)?;

            *slot = u8::from_str_radix(pair_text, 16).map_err(|_| PlanError::BadHashText)?;
        } // End of for pair.

        Ok(Self(bytes))
    } // End of fn from_str.
} // End of impl FromStr for PlanHash.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let hash = PlanHash([0xab; 32]);
        let parsed: PlanHash = hash.to_string().parse().unwrap();

        assert_eq!(parsed, hash);
        assert!(matches!(
            "xyz".parse::<PlanHash>(),
            Err(PlanError::BadHashText)
        ));
    } // End of fn hex_round_trips.
} // End of mod tests.
