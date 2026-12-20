//! The seam to the elevated helper's Disk Cleanup catalogue.
//!
//! The fixed table of Disk Cleanup handlers keyed by rule id, and the fixed profile number,
//! live in [`crate::elevation::catalogue`], which the helper also uses to refuse anything
//! else. The executor reads them through [`DiskCleanupLookup::catalogue`]; unit tests swap in a
//! fixed lookup. With no handler known for a rule, the item fails ("no Disk Cleanup handler")
//! and nothing runs: the lookup fails closed.

use crate::elevation::catalogue::{DISK_CLEANUP_PROFILE, disk_cleanup_handler};

/// Looks up Disk Cleanup handler key names by rule id, plus the fixed `/sagerun` profile.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DiskCleanupLookup {
    /// The handler key name under `VolumeCaches` for a rule id.
    handler: fn(&str) -> Option<&'static str>,
    /// The profile number written to `StateFlagsNNNN`.
    profile: u16,
} // End of struct DiskCleanupLookup.

impl DiskCleanupLookup {
    /// The catalogue the elevated helper enforces.
    pub(crate) fn catalogue() -> Self {
        Self {
            handler: disk_cleanup_handler,
            profile: DISK_CLEANUP_PROFILE,
        }
    } // End of fn catalogue.

    /// A lookup from a fixed handler function and profile (tests).
    #[cfg(test)]
    pub(crate) fn from_parts(handler: fn(&str) -> Option<&'static str>, profile: u16) -> Self {
        Self { handler, profile }
    } // End of fn from_parts.

    /// The handler for `rule_id`, if the catalogue has one.
    pub(crate) fn handler(&self, rule_id: &str) -> Option<&'static str> {
        (self.handler)(rule_id)
    } // End of fn handler.

    /// The `/sagerun` profile number.
    pub(crate) fn profile(&self) -> u16 {
        self.profile
    } // End of fn profile.
} // End of impl DiskCleanupLookup.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elevation::catalogue::DISK_CLEANUP_HANDLERS;

    #[test]
    fn execute_lookup_reads_the_helper_catalogue() {
        let lookup = DiskCleanupLookup::catalogue();

        for (rule_id, handler) in DISK_CLEANUP_HANDLERS {
            assert_eq!(lookup.handler(rule_id), Some(handler));
        }
        assert_eq!(lookup.handler("test.not.a.handler"), None);
        assert_eq!(lookup.profile(), DISK_CLEANUP_PROFILE);
    } // End of fn execute_lookup_reads_the_helper_catalogue.
} // End of mod tests.
