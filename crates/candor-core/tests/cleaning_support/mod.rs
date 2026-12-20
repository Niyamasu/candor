//! Shared fixtures of the cleaning tests: rule text, a fake machine and a plan runner.
//!
//! Rule text uses TOML literal strings ('...') so the CLI's message-id scanner, which looks for
//! double-quoted ids, does not mistake test titles for real message ids.

#![allow(
    dead_code,
    reason = "each test binary uses a different part of the support"
)]
#![expect(
    clippy::expect_used,
    reason = "test helpers: a fixture that cannot be built must stop the test"
)]

use std::path::{Path, PathBuf};

use candor_core::cleaning::{
    CleanupPlan, ExclusionList, PlanError, PlanId, PlanInputs, ProtectedPaths, build_plan,
    matcher::TICKS_PER_DAY,
};
use candor_core::report::{MessageFormatter, ReportError};
use candor_os::{
    CancelToken, EntryMetadata, FileAttributes, FileId, FileKey, FileTime, KnownFolder,
    KnownFolders, Message, MessageArg, ProcessAccess, ProcessInfo, ProcessKey, ReparseTag,
    SystemTotals, Timestamps, VolumeSerial,
};
use candor_rules::{RuleSet, RuleSetHash, RuleSetSource};
use candor_testkit::fakes::{FakeInUse, FakeKnownFolders, FakeSyncRoots};
use candor_testkit::{FakeResources, FakeVolume, ProcessSpec};

/// The fixed "now" of every fake plan.
pub fn now() -> FileTime {
    FileTime(10_000 * TICKS_PER_DAY)
}

/// The time `days` before [`now`].
pub fn days_ago(days: u64) -> FileTime {
    FileTime(now().0 - days * TICKS_PER_DAY)
}

/// The fake machine's root folder.
pub fn root() -> PathBuf {
    PathBuf::from(r"D:\v")
}

/// One rule, written as TOML.
#[derive(Debug, Clone)]
pub struct RuleText {
    pub id: &'static str,
    pub risk: &'static str,
    pub roots: Vec<&'static str>,
    pub kind: &'static str,
    pub include: Vec<&'static str>,
    pub exclude: Vec<&'static str>,
    pub markers: Vec<&'static str>,
    pub older_than_days: Option<u32>,
    pub processes: Vec<&'static str>,
    pub action: &'static str,
} // End of struct RuleText.

impl Default for RuleText {
    fn default() -> Self {
        Self {
            id: "test.temp",
            risk: "safe",
            roots: vec![r"{known:Temp}"],
            kind: "files",
            include: vec!["**/*.tmp"],
            exclude: Vec::new(),
            markers: Vec::new(),
            older_than_days: None,
            processes: Vec::new(),
            action: "kind = 'quarantine'",
        }
    }
} // End of impl Default for RuleText.

impl RuleText {
    /// The `[[rule]]` block.
    pub fn to_toml(&self) -> String {
        let list = |items: &[&str]| -> String {
            items
                .iter()
                .map(|item| format!("'{item}'"))
                .collect::<Vec<String>>()
                .join(", ")
        };
        let age: String = self
            .older_than_days
            .map(|days| format!("older_than_days = {days}\n"))
            .unwrap_or_default();

        format!(
            "[[rule]]\nid = '{id}'\nversion = '1.0.0'\ntitle = 'rules-t-title'\n\
             description = 'rules-t-description'\nbenefit = 'rules-t-benefit'\nrisk = '{risk}'\n\
             os = ['windows']\n[rule.detect]\nroots = [{roots}]\nkind = '{kind}'\n\
             include = [{include}]\nexclude = [{exclude}]\nmarkers = [{markers}]\n\
             [rule.preconditions]\n{age}processes_not_running = [{processes}]\n\
             [rule.action]\n{action}\n[rule.measure]\nexpected = 'allocated-size'\n\
             verify = 'free-space-delta'\n[[rule.references]]\n\
             url = 'https://example.invalid/doc'\nnote = 'test'\n",
            id = self.id,
            risk = self.risk,
            roots = list(&self.roots),
            kind = self.kind,
            include = list(&self.include),
            exclude = list(&self.exclude),
            markers = list(&self.markers),
            processes = list(&self.processes),
            action = self.action,
        )
    }
} // End of impl RuleText.

/// A rule set of `rules`, built without the lint (the lint has its own tests).
pub fn rule_set(rules: &[RuleText]) -> RuleSet {
    let body: String = rules.iter().map(RuleText::to_toml).collect();
    let text: String =
        format!("schema = 1\nruleset = {{ id = 'candor.test', version = '1.0.0' }}\n{body}");
    let source: RuleSetSource = toml::from_str(&text).expect("test rule text parses");

    RuleSet::new(source, RuleSetHash::of_bytes(text.as_bytes()))
}

/// Metadata of a plain file written `age_days` before [`now`].
pub fn file(size: u64, age_days: u64) -> EntryMetadata {
    let time: FileTime = days_ago(age_days);

    EntryMetadata {
        name: "f".into(),
        file_key: None,
        logical_size: size,
        allocated_size: Some(size),
        attributes: FileAttributes(FileAttributes::ARCHIVE),
        reparse_tag: None,
        times: Timestamps {
            created: Some(time),
            last_write: Some(time),
            last_access: Some(time),
        },
        link_count: Some(1),
    }
}

/// Metadata of a folder written `age_days` before [`now`].
pub fn folder(age_days: u64) -> EntryMetadata {
    EntryMetadata {
        attributes: FileAttributes(FileAttributes::DIRECTORY),
        allocated_size: Some(0),
        ..file(0, age_days)
    }
}

/// Metadata of a junction.
pub fn junction() -> EntryMetadata {
    EntryMetadata {
        attributes: FileAttributes(FileAttributes::DIRECTORY | FileAttributes::REPARSE_POINT),
        reparse_tag: Some(ReparseTag(ReparseTag::MOUNT_POINT)),
        ..folder(100)
    }
}

/// Metadata of a cloud-only placeholder file.
pub fn placeholder(size: u64) -> EntryMetadata {
    EntryMetadata {
        attributes: FileAttributes(FileAttributes::ARCHIVE | FileAttributes::RECALL_ON_DATA_ACCESS),
        ..file(size, 100)
    }
}

/// A file key on volume 1.
pub fn key(file: u128) -> FileKey {
    FileKey {
        volume: VolumeSerial(1),
        file: FileId(file),
    }
}

/// The fake machine.
pub struct Machine {
    pub folders: FakeKnownFolders,
    pub volume: FakeVolume,
    pub in_use: FakeInUse,
    pub sync: FakeSyncRoots,
    pub processes: FakeResources,
    pub exclusions: ExclusionList,
    pub quarantine_root: Option<PathBuf>,
    pub cancel: CancelToken,
} // End of struct Machine.

impl Machine {
    /// A machine under [`root`] with every known folder present and empty.
    pub fn new() -> Self {
        let folders = FakeKnownFolders::under(&root());
        let mut volume = FakeVolume::new(root());
        let every: [KnownFolder; 11] = [
            KnownFolder::Profile,
            KnownFolder::LocalAppData,
            KnownFolder::RoamingAppData,
            KnownFolder::UserPrograms,
            KnownFolder::Downloads,
            KnownFolder::Temp,
            KnownFolder::Windows,
            KnownFolder::ProgramFiles,
            KnownFolder::ProgramFilesX86,
            KnownFolder::ProgramData,
            KnownFolder::UserProfiles,
        ];

        for known in every {
            let path: PathBuf = folders.path(known).expect("fake folder exists");

            volume.add_entry(path, folder(500));
        }

        Self {
            folders,
            volume,
            in_use: FakeInUse::default(),
            sync: FakeSyncRoots::default(),
            processes: FakeResources::new(SystemTotals::default()),
            exclusions: ExclusionList::default(),
            quarantine_root: Some(root().join("CandorQuarantine")),
            cancel: CancelToken::new(),
        }
    }

    /// The path of a known folder.
    pub fn known(&self, known: KnownFolder) -> PathBuf {
        self.folders.path(known).expect("fake folder exists")
    }

    /// The temp folder.
    pub fn temp(&self) -> PathBuf {
        self.known(KnownFolder::Temp)
    }

    /// Adds `metadata` at `path`.
    pub fn add(&mut self, path: impl AsRef<Path>, metadata: EntryMetadata) -> &mut Self {
        self.volume.add_entry(path, metadata);
        self
    }

    /// Reports `image` as running.
    pub fn run_process(&mut self, image: &str) {
        let spec = ProcessSpec {
            info: ProcessInfo {
                key: ProcessKey {
                    pid: 42,
                    start_time: FileTime(1),
                },
                parent_pid: None,
                image_name: image.to_owned(),
                image_path: None,
                package_id: None,
                session_id: None,
                access: ProcessAccess::Limited,
            },
            memory: None,
            cpu: None,
            io: None,
            issue: None,
        };

        self.processes.push_frame(vec![spec]);
    }

    /// Builds the plan of `rules`.
    pub fn try_plan(&self, rules: &RuleSet) -> Result<CleanupPlan, PlanError> {
        let protected = ProtectedPaths::from_known_folders(&self.folders)?;
        let inputs = PlanInputs {
            volume: &self.volume,
            folders: &self.folders,
            sync_roots: &self.sync,
            in_use: &self.in_use,
            processes: &self.processes,
            rules,
            exclusions: &self.exclusions,
            protected: &protected,
            quarantine_root: self.quarantine_root.as_deref(),
            os_build: Some(26_100),
            now: now(),
            id: PlanId("test-plan".to_owned()),
            cancel: &self.cancel,
        };

        build_plan(&inputs)
    }

    /// Builds the plan of `rules`, which must succeed.
    pub fn plan(&self, rules: &RuleSet) -> CleanupPlan {
        self.try_plan(rules).expect("plan builds")
    }
} // End of impl Machine.

/// The item paths of a plan, in order.
pub fn item_paths(plan: &CleanupPlan) -> Vec<PathBuf> {
    plan.items.iter().map(|item| item.path.clone()).collect()
}

/// Renders a message as `id(name=value, ...)`, so snapshots show ids and arguments exactly.
pub struct IdFormatter;

impl MessageFormatter for IdFormatter {
    fn format(&self, message: &Message) -> Result<String, ReportError> {
        let args: Vec<String> = message
            .args()
            .iter()
            .map(|(name, value)| format!("{name}={}", arg_text(value)))
            .collect();
        let has_args = !args.is_empty();

        if has_args {
            Ok(format!("{}({})", message.id(), args.join(", ")))
        } else {
            Ok(message.id().to_owned())
        }
    }
} // End of impl MessageFormatter for IdFormatter.

/// One argument as text.
fn arg_text(value: &MessageArg) -> String {
    match value {
        MessageArg::Text(text) => text.clone(),
        MessageArg::Integer(number) => number.to_string(),
        MessageArg::Unsigned(number) => number.to_string(),
        MessageArg::Decimal(number) => number.to_string(),
        other => format!("{other:?}"),
    }
}
