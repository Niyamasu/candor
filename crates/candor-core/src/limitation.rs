//! The [`Limitation`] value and the shared limitation messages.
//!
//! The type lives in `candor-os` so OS implementations can return it; the core re-exports it
//! and adds constructors for the limitations every part shares. Their message ids are defined
//! in `i18n/en-US/limitations.ftl`.

pub use candor_os::{Limitation, LimitationSeverity, Message, MessageArg};

/// Message ids defined in `limitations.ftl`.
pub mod ids {
    /// "This needs administrator rights, and default commands never ask for them."
    pub const NEEDS_ADMIN_WHY: &str = "limitation-needs-admin-why";
    /// "Run the elevated command for this operation; Candor says why before it asks."
    pub const RUN_ELEVATED_HOW: &str = "limitation-run-elevated-how";
    /// "This version of the operating system does not offer it."
    pub const UNSUPPORTED_OS_WHY: &str = "limitation-unsupported-os-why";
    /// "The scan stopped adding entries after { $limit } items."
    pub const TREE_CAPACITY_WHAT: &str = "limitation-tree-capacity-what";
    /// "The scan model indexes entries with 32-bit numbers."
    pub const TREE_CAPACITY_WHY: &str = "limitation-tree-capacity-why";
    /// "Scan a smaller folder, or scan each top-level folder separately."
    pub const TREE_CAPACITY_HOW: &str = "limitation-tree-capacity-how";
} // End of mod ids.

/// A capability that needs administrator rights, which default commands never request.
#[must_use]
pub fn needs_elevation(what: Message) -> Limitation {
    let why = Message::new(ids::NEEDS_ADMIN_WHY);
    let how = Message::new(ids::RUN_ELEVATED_HOW);

    Limitation::new(what, why, LimitationSeverity::Unavailable).with_how_to_enable(how)
} // End of fn needs_elevation.

/// A capability this operating system version does not offer.
#[must_use]
pub fn unsupported_by_os(what: Message) -> Limitation {
    let why = Message::new(ids::UNSUPPORTED_OS_WHY);

    Limitation::new(what, why, LimitationSeverity::Unavailable)
} // End of fn unsupported_by_os.

/// The scan tree reached its entry limit; the result is partial.
#[must_use]
pub fn tree_capacity(limit: u64) -> Limitation {
    let what = Message::new(ids::TREE_CAPACITY_WHAT).with_arg("limit", limit);
    let why = Message::new(ids::TREE_CAPACITY_WHY);
    let how = Message::new(ids::TREE_CAPACITY_HOW);

    Limitation::new(what, why, LimitationSeverity::Partial).with_how_to_enable(how)
} // End of fn tree_capacity.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_elevation_says_how_to_enable() {
        let limitation = needs_elevation(Message::new("limitation-tree-capacity-what"));

        assert_eq!(limitation.why().id(), ids::NEEDS_ADMIN_WHY);
        assert_eq!(
            limitation.how_to_enable().map(Message::id),
            Some(ids::RUN_ELEVATED_HOW)
        );
        assert_eq!(limitation.severity(), LimitationSeverity::Unavailable);
    } // End of fn needs_elevation_says_how_to_enable.

    #[test]
    fn tree_capacity_is_partial_and_names_the_limit() {
        let limitation = tree_capacity(42);

        assert_eq!(limitation.severity(), LimitationSeverity::Partial);
        assert_eq!(
            limitation.what().args().get("limit"),
            Some(&MessageArg::Unsigned(42))
        );
    } // End of fn tree_capacity_is_partial_and_names_the_limit.
} // End of mod tests.
