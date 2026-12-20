//! Test-only support for the Candor workspace (never shipped).
//!
//! - [`sandbox`]: the [`Sandbox`] guard. Tests create files only inside a fresh folder under
//!   `CANDOR_TEST_ROOT`; the profile, the Windows directory, the temp folder, the system drive
//!   and device paths are refused with an error.
//! - [`tree_builder`]: [`TreeBuilder`] creates known folders and files (sizes, content, times)
//!   inside a sandbox.
//! - [`fakes`]: in-memory implementations of every `candor-os` trait, so core logic is tested
//!   on any OS without touching the real system.
//! - [`golden`]: the `rules/tests/<rule-id>/tree.toml` golden-tree format.

#![forbid(unsafe_code)]

pub mod browser_profiles;
pub mod fakes;
pub mod golden;
pub mod images;
pub mod sandbox;
pub mod tree_builder;

#[cfg(windows)]
pub mod windows_fixtures;

pub use fakes::{
    FakeCapabilities, FakeContent, FakeProbe, FakeResources, FakeVolume, ProcessSpec, ResourceCall,
};
pub use fakes::{FakeFileSystem, SandboxFileOps};
pub use sandbox::{GuardEnv, Refusal, Sandbox, SandboxError, TEST_ROOT_VAR};
pub use tree_builder::{EntryTimes, TreeBuilder};
