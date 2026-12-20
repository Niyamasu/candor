//! The rule-file types: serde for TOML, schemars for the JSON Schema.
//!
//! Every struct rejects unknown fields, so a typo is an error, not a silently ignored key.
//! Text fields that the user sees (`title`, `description`, `benefit`, reference notes) are
//! Fluent message ids, never display text.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The schema major version this build reads; other majors are rejected.
pub const SUPPORTED_SCHEMA: u32 = 1;

/// A rule file as written (before validation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSetSource {
    /// The schema major version (must equal [`SUPPORTED_SCHEMA`]).
    pub schema: u32,
    /// The rule set's id and semantic version.
    pub ruleset: RuleSetId,
    /// The rules, in file order.
    #[serde(rename = "rule", default)]
    pub rules: Vec<Rule>,
} // End of struct RuleSetSource.

/// A rule set's identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSetId {
    /// Dotted lowercase id, for example `candor.windows.core`.
    pub id: String,
    /// Semantic version `MAJOR.MINOR.PATCH` (see `rules/CHANGELOG.md`).
    pub version: String,
} // End of struct RuleSetId.

/// SHA-256 of a rule file's exact bytes, recorded with every plan item and removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleSetHash(pub [u8; 32]);

impl RuleSetHash {
    /// Hashes `bytes` with SHA-256.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(bytes).into();

        Self(digest)
    } // End of fn of_bytes.
} // End of impl RuleSetHash.

impl fmt::Display for RuleSetHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        } // End of for byte.

        Ok(())
    } // End of fn fmt.
} // End of impl fmt::Display for RuleSetHash.

/// A loaded, validated rule set with the hash of its source bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    source: RuleSetSource,
    hash: RuleSetHash,
} // End of struct RuleSet.

impl RuleSet {
    /// Wraps an already validated source; only [`crate::load_rule_set`] and tests build one.
    #[must_use]
    pub fn new(source: RuleSetSource, hash: RuleSetHash) -> Self {
        Self { source, hash }
    } // End of fn new.

    /// The rule set's id and version.
    #[must_use]
    pub fn id(&self) -> &RuleSetId {
        &self.source.ruleset
    } // End of fn id.

    /// The rules, in file order.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.source.rules
    } // End of fn rules.

    /// The SHA-256 of the source bytes.
    #[must_use]
    pub fn hash(&self) -> RuleSetHash {
        self.hash
    } // End of fn hash.

    /// The rule with `id`, if any.
    #[must_use]
    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.source.rules.iter().find(|rule| rule.id == id)
    } // End of fn rule.
} // End of impl RuleSet.

/// One cleanup rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Dotted lowercase id, unique in the set, for example `win.user-temp`.
    pub id: String,
    /// Semantic version of this rule.
    pub version: String,
    /// Fluent id of the title (`rules-...`).
    pub title: String,
    /// Fluent id of the description (`rules-...`).
    pub description: String,
    /// Fluent id of the benefit explanation (`rules-...`).
    pub benefit: String,
    /// The risk level.
    pub risk: RiskLevel,
    /// Operating systems the rule applies to (`windows`).
    pub os: Vec<String>,
    /// Lowest Windows build the rule applies to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_build: Option<u32>,
    /// Where and what to look for.
    pub detect: Detect,
    /// What must hold before an item is acted on.
    #[serde(default)]
    pub preconditions: Preconditions,
    /// The proposed action.
    pub action: RuleAction,
    /// How the benefit is estimated and verified.
    pub measure: Measure,
    /// Sources for the rule (at least one).
    pub references: Vec<Reference>,
} // End of struct Rule.

/// Risk level: Safe items may be pre-selected, Review items never are, Advanced items act only
/// through an OS mechanism.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    /// Regenerated data; may be pre-selected.
    Safe,
    /// The user must look at each item; never pre-selected.
    Review,
    /// Only through an OS tool (`os-command`), often with administrator rights.
    Advanced,
} // End of enum RiskLevel.

/// Where a rule looks and what counts as a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Detect {
    /// Root folders, each `{env:NAME}` or `{known:Folder}` optionally followed by a relative
    /// suffix (`{known:LocalAppData}\CrashDumps`). Empty for pure `os-command` rules.
    #[serde(default)]
    pub roots: Vec<String>,
    /// What is a candidate: files, folders, or build folders next to project markers.
    pub kind: DetectKind,
    /// Globs relative to a root that a candidate must match.
    #[serde(default)]
    pub include: Vec<String>,
    /// Globs relative to a root that remove a candidate.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Project markers for `project-artifact` (for example `Cargo.toml` next to `target`).
    #[serde(default)]
    pub markers: Vec<String>,
    /// Must be false: reparse points are never followed (validated).
    #[serde(default)]
    pub follow_reparse_points: bool,
} // End of struct Detect.

/// What a candidate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DetectKind {
    /// Files matching the globs.
    Files,
    /// Whole folders matching the globs.
    Dirs,
    /// Build folders whose parent holds one of the markers.
    ProjectArtifact,
    /// No file candidates: the rule only runs an OS tool or reports.
    None,
} // End of enum DetectKind.

/// A parsed root: its base and the relative suffix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RuleRoot {
    /// `{env:NAME}` plus suffix.
    Env {
        /// The variable name.
        name: String,
        /// The relative suffix (may be empty).
        suffix: String,
    },
    /// `{known:Folder}` plus suffix.
    Known {
        /// The known folder.
        folder: KnownRoot,
        /// The relative suffix (may be empty).
        suffix: String,
    },
} // End of enum RuleRoot.

/// Known folders a root may start from (mirrors `candor_os::KnownFolder`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KnownRoot {
    /// The user's profile.
    Profile,
    /// `%LOCALAPPDATA%`.
    LocalAppData,
    /// `%APPDATA%`.
    RoamingAppData,
    /// The Downloads folder.
    Downloads,
    /// `%TEMP%`.
    Temp,
    /// `%ProgramData%` (only the cache folders a rule names; see the protected-path policy).
    ProgramData,
    /// `%SystemRoot%` (only for `report-only` and `os-command` rules).
    Windows,
} // End of enum KnownRoot.

/// Conditions checked at plan time and again before acting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Preconditions {
    /// Process image names that must not be running (for example `chrome.exe`).
    #[serde(default)]
    pub processes_not_running: Vec<String>,
    /// Skip files another process holds open (Restart Manager).
    #[serde(default = "always_true")]
    pub not_in_use: bool,
    /// Only items not written for at least this many days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than_days: Option<u32>,
    /// Must be true: cloud placeholders are always skipped (validated).
    #[serde(default = "always_true")]
    pub skip_cloud_placeholders: bool,
} // End of struct Preconditions.

impl Default for Preconditions {
    fn default() -> Self {
        Self {
            processes_not_running: Vec::new(),
            not_in_use: true,
            older_than_days: None,
            skip_cloud_placeholders: true,
        }
    } // End of fn default.
} // End of impl Default for Preconditions.

/// The serde default for flags that must stay on.
fn always_true() -> bool {
    true
} // End of fn always_true.

/// The action a rule proposes; `match` must cover every variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RuleAction {
    /// Move to the quarantine store (restorable until purge).
    Quarantine,
    /// Send to the Recycle Bin.
    Recycle,
    /// Run an OS tool with exact arguments.
    OsCommand {
        /// The program, from the closed set.
        program: RuleProgram,
        /// The exact arguments of the real run.
        args: Vec<String>,
        /// The exact arguments of the dry run (analysis); empty when the tool has none.
        #[serde(default)]
        dry_run_args: Vec<String>,
        /// True when the tool needs administrator rights (runs in `candor-elevated`).
        needs_admin: bool,
    },
    /// Only measure and explain; never act.
    ReportOnly,
} // End of enum RuleAction.

/// OS tools a rule may name (mirrors `candor_os::SystemProgram`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuleProgram {
    /// `Dism.exe`.
    Dism,
    /// `cleanmgr.exe`.
    Cleanmgr,
    /// `vssadmin.exe`.
    Vssadmin,
    /// `powercfg.exe`.
    Powercfg,
    /// Windows PowerShell, only for `Delete-DeliveryOptimizationCache`.
    WindowsPowershell,
} // End of enum RuleProgram.

/// How the benefit is estimated and verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Measure {
    /// The expected-bytes estimate.
    pub expected: MeasureExpected,
    /// The verification after the run.
    pub verify: MeasureVerify,
} // End of struct Measure.

/// The expected-bytes estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MeasureExpected {
    /// Sum of allocated sizes (unknown allocated size counts its logical size).
    AllocatedSize,
    /// Sum of logical sizes.
    LogicalSize,
    /// Parsed from the dry-run output of the OS tool.
    CommandOutput,
    /// Not estimable before running.
    Unknown,
} // End of enum MeasureExpected.

/// The verification after the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MeasureVerify {
    /// Free space before and after on each touched volume.
    FreeSpaceDelta,
    /// Nothing is verified (report-only rules).
    None,
} // End of enum MeasureVerify.

/// A source for a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// The documentation URL (never fetched by Candor).
    pub url: String,
    /// What the source says, in English, for maintainers (not shown to users).
    pub note: String,
} // End of struct Reference.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_sha256_hex() {
        let hash: RuleSetHash = RuleSetHash::of_bytes(b"");

        assert_eq!(
            hash.to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    } // End of fn hash_is_sha256_hex.
} // End of mod tests.
