//! "Can this machine do X?" answered as a value, with a [`Limitation`] when it cannot.
//!
//! Front ends ask before a command runs, so a missing capability is shown as "what, why, how to
//! enable" instead of surfacing later as a failed call.

use crate::message::Limitation;

/// A capability an OS implementation may or may not offer here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Capability {
    /// Enumerating directories with per-entry metadata.
    DirectoryEnumeration,
    /// Reporting 128-bit file keys during enumeration.
    FileKeys,
    /// Reporting allocated sizes (compressed, sparse and WOF files).
    AllocatedSizes,
    /// Reading the content of local (non-cloud) files.
    ContentRead,
    /// Checking path existence by attributes only.
    PathProbe,
    /// Lowering the scan's own priority to background mode.
    BackgroundPriority,
    /// Listing processes.
    ProcessList,
    /// Reading per-process memory counters.
    ProcessMemory,
    /// Reading the private working set per process.
    PrivateWorkingSet,
    /// Reading per-process CPU times.
    ProcessCpu,
    /// Reading per-process I/O counters.
    ProcessIo,
    /// Listing TCP and UDP endpoints per process.
    Connections,
    /// Reading per-process network byte counts (needs an elevated kernel trace; not Phase 1).
    NetworkBytes,
    /// Reading GPU engine and GPU memory counters.
    GpuCounters,
    /// Reading the modified, standby and free memory lists.
    MemoryLists,
    /// Mapping services to their host processes.
    ServiceMap,
    /// Reading packaged-app identities.
    PackageIdentity,
} // End of enum Capability.

/// Whether a capability is available here.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum CapabilityStatus {
    /// Fully available.
    Available,
    /// Available with gaps (some items or numbers missing), described by the limitation.
    Partial(Limitation),
    /// Not available; the limitation says why and how to enable it.
    Unavailable(Limitation),
} // End of enum CapabilityStatus.

impl CapabilityStatus {
    /// The limitation, when the capability is partial or unavailable.
    #[must_use]
    pub fn limitation(&self) -> Option<&Limitation> {
        match self {
            Self::Available => None,
            Self::Partial(limitation) | Self::Unavailable(limitation) => Some(limitation),
        } // End of match self.
    } // End of fn limitation.

    /// True when the capability can be used, fully or partly.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !matches!(self, Self::Unavailable(_))
    } // End of fn is_usable.
} // End of impl CapabilityStatus.

/// Answers capability questions without side effects (no prompts, no privilege changes).
pub trait CapabilityQuery: Send + Sync {
    /// Says whether `capability` is available here.
    fn capability(&self, capability: Capability) -> CapabilityStatus;
} // End of trait CapabilityQuery.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{LimitationSeverity, Message};

    #[test]
    fn partial_is_usable_and_carries_its_limitation() {
        let limitation = Limitation::new(
            Message::new("test-what"),
            Message::new("test-why"),
            LimitationSeverity::Partial,
        );
        let partial = CapabilityStatus::Partial(limitation.clone());
        let unavailable = CapabilityStatus::Unavailable(limitation);

        assert!(partial.is_usable());
        assert!(partial.limitation().is_some());
        assert!(!unavailable.is_usable());
        assert!(CapabilityStatus::Available.limitation().is_none());
    } // End of fn partial_is_usable_and_carries_its_limitation.
} // End of mod tests.
