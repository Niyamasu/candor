//! [`FakeCapabilities`]: a [`CapabilityQuery`] answering from a map.

use std::collections::HashMap;

use candor_os::{Capability, CapabilityQuery, CapabilityStatus};

/// Answers every capability as available unless a status was set for it.
#[derive(Debug, Clone, Default)]
pub struct FakeCapabilities {
    statuses: HashMap<Capability, CapabilityStatus>,
} // End of struct FakeCapabilities.

impl FakeCapabilities {
    /// Creates a fake where everything is available.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Sets the status returned for `capability`.
    pub fn set(&mut self, capability: Capability, status: CapabilityStatus) -> &mut Self {
        self.statuses.insert(capability, status);
        self
    } // End of fn set.
} // End of impl FakeCapabilities.

impl CapabilityQuery for FakeCapabilities {
    fn capability(&self, capability: Capability) -> CapabilityStatus {
        self.statuses
            .get(&capability)
            .cloned()
            .unwrap_or(CapabilityStatus::Available)
    } // End of fn capability.
} // End of impl CapabilityQuery for FakeCapabilities.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{Limitation, LimitationSeverity, Message};

    #[test]
    fn unset_capabilities_are_available() {
        let mut fake = FakeCapabilities::new();
        let limitation = Limitation::new(
            Message::new("test-what"),
            Message::new("test-why"),
            LimitationSeverity::Unavailable,
        );

        fake.set(
            Capability::GpuCounters,
            CapabilityStatus::Unavailable(limitation),
        );

        assert_eq!(
            fake.capability(Capability::ProcessList),
            CapabilityStatus::Available
        );
        assert!(!fake.capability(Capability::GpuCounters).is_usable());
    } // End of fn unset_capabilities_are_available.
} // End of mod tests.
