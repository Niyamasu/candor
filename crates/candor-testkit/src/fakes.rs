//! In-memory fakes of every `candor-os` trait.
//!
//! They hold their data in plain maps, record what callers did (for example every content
//! open), and never touch the real system.

pub mod capabilities;
pub mod cleaning;
pub mod content;
pub mod drives;
pub mod file_system;
pub mod privacy;
pub mod probe;
pub mod recovery;
pub mod resources;
pub mod sandbox_fs;
pub mod software;
pub mod startup;
pub mod volume;

pub use capabilities::FakeCapabilities;
pub use cleaning::{
    FakeElevation, FakeFreeSpace, FakeIdentity, FakeInUse, FakeKnownFolders, FakeRecycleBin,
    FakeRunner, FakeSyncRoots,
};
pub use content::FakeContent;
pub use drives::{FakeDriveHealth, FakePowerSource};
pub use file_system::{FakeFileSystem, FakeNodeKind};
pub use privacy::{FakePrivacy, PrivacyCall};
pub use probe::FakeProbe;
pub use recovery::{
    FakeElevatedSessions, FakeRecycleBinReader, FakeShadowCopies, FakeVolumeIdentity,
    SandboxFileReader, SandboxRecoveredFiles, SessionLog,
};
pub use resources::{FakeResources, ProcessSpec, ResourceCall};
pub use sandbox_fs::{KeySource, SandboxFileOps};
pub use software::FakeInstalledSoftware;
pub use startup::{FakeServiceStore, FakeSignatureVerifier, FakeStartupStore, FakeTaskStore};
pub use volume::FakeVolume;
