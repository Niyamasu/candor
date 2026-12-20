//! The user's exclusion list (`%LOCALAPPDATA%\Candor\exclusions.toml`).
//!
//! Paths (exact or whole subtree, case-insensitive), file keys and rule ids. Checked when
//! planning, again per item right before execution, and again inside `candor-elevated`.

use std::path::{Path, PathBuf};

use candor_os::{FileKey, Message, ToMessage};
use serde::{Deserialize, Serialize};

use super::error::PlanError;
use super::path_compare::ComparablePath;

/// The schema version of `exclusions.toml`.
pub const EXCLUSIONS_SCHEMA_VERSION: u32 = 1;

/// How much a path exclusion covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExclusionScope {
    /// Only this path.
    Exact,
    /// This path and everything below it.
    Subtree,
} // End of enum ExclusionScope.

/// One excluded path as written in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathExclusion {
    /// The path.
    #[serde(with = "super::wide_path")]
    pub path: PathBuf,
    /// Exact or subtree.
    pub scope: ExclusionScope,
} // End of struct PathExclusion.

/// One excluded rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExclusion {
    /// The rule id.
    pub id: String,
} // End of struct RuleExclusion.

/// One excluded file, by key (survives renames).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileExclusion {
    /// The key as `volume:fileid` in hex (the `FileKey` display form).
    pub key: String,
} // End of struct FileExclusion.

/// The file format.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionFile {
    /// Always [`EXCLUSIONS_SCHEMA_VERSION`] when written by this version.
    pub schema_version: u32,
    /// Excluded paths.
    #[serde(default, rename = "path")]
    pub paths: Vec<PathExclusion>,
    /// Excluded rules.
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleExclusion>,
    /// Excluded files by key.
    #[serde(default, rename = "file")]
    pub files: Vec<FileExclusion>,
} // End of struct ExclusionFile.

/// What a guard asks about one candidate.
#[derive(Debug, Clone, Copy)]
pub struct ExclusionQuery<'a> {
    /// The path as found, or the final path resolved by handle.
    pub path: &'a Path,
    /// The file key, when known.
    pub file_key: Option<FileKey>,
    /// The rule that matched.
    pub rule_id: &'a str,
} // End of struct ExclusionQuery.

/// Which entry of the list excluded a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ExclusionHit {
    /// The rule id is excluded.
    Rule,
    /// The file key is excluded.
    FileKey,
    /// A path entry covers the candidate.
    Path,
    /// The candidate's path cannot be placed (device, volume-GUID or relative form).
    UnplaceablePath,
} // End of enum ExclusionHit.

impl ToMessage for ExclusionHit {
    fn to_message(&self) -> Message {
        let id: &'static str = match self {
            Self::Rule => "plan-excluded-rule",
            Self::FileKey => "plan-excluded-file-key",
            Self::Path => "plan-excluded-path",
            Self::UnplaceablePath => "plan-excluded-unplaceable-path",
        }; // End of match self.

        Message::new(id)
    } // End of fn to_message.
} // End of impl ToMessage for ExclusionHit.

/// The loaded exclusion list, ready for queries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExclusionList {
    file: ExclusionFile,
    compiled: Vec<(ComparablePath, ExclusionScope)>,
    keys: Vec<FileKey>,
} // End of struct ExclusionList.

impl ExclusionList {
    /// Parses `exclusions.toml` text.
    ///
    /// # Errors
    ///
    /// [`PlanError::Exclusions`] for invalid TOML, unknown fields, a newer schema or a bad key.
    pub fn from_toml(text: &str) -> Result<Self, PlanError> {
        let file: ExclusionFile =
            toml::from_str(text).map_err(|error| PlanError::Exclusions(error.to_string()))?;
        let is_supported = file.schema_version == EXCLUSIONS_SCHEMA_VERSION;

        if !is_supported {
            return Err(PlanError::Exclusions(format!(
                "schema_version {} is not supported",
                file.schema_version
            )));
        } // End of if not is_supported.

        Self::from_file(file)
    } // End of fn from_toml.

    /// Builds the list from the parsed file.
    ///
    /// # Errors
    ///
    /// [`PlanError::Exclusions`] for a file key that is not `volume:fileid` hex.
    pub fn from_file(file: ExclusionFile) -> Result<Self, PlanError> {
        let compiled: Vec<(ComparablePath, ExclusionScope)> = file
            .paths
            .iter()
            .map(|entry| (ComparablePath::new(&entry.path), entry.scope))
            .collect();
        let keys: Vec<FileKey> = file
            .files
            .iter()
            .map(|entry| parse_file_key(&entry.key))
            .collect::<Result<Vec<FileKey>, PlanError>>()?;

        Ok(Self {
            file,
            compiled,
            keys,
        })
    } // End of fn from_file.

    /// Serializes the list as `exclusions.toml` text.
    ///
    /// # Errors
    ///
    /// [`PlanError::Exclusions`] when TOML encoding fails.
    pub fn to_toml(&self) -> Result<String, PlanError> {
        toml::to_string(&self.file).map_err(|error| PlanError::Exclusions(error.to_string()))
    } // End of fn to_toml.

    /// The file form.
    #[must_use]
    pub fn file(&self) -> &ExclusionFile {
        &self.file
    } // End of fn file.

    /// True when the candidate is excluded by path, key or rule id.
    ///
    /// A device-namespace, volume-GUID or relative path cannot be placed against the list, so
    /// it counts as excluded (the safe direction).
    #[must_use]
    pub fn excludes(&self, query: &ExclusionQuery<'_>) -> bool {
        self.matching(query).is_some()
    } // End of fn excludes.

    /// Why the candidate is excluded, or `None` when it is not.
    #[must_use]
    pub fn matching(&self, query: &ExclusionQuery<'_>) -> Option<ExclusionHit> {
        let is_rule_excluded = self.file.rules.iter().any(|rule| rule.id == query.rule_id);
        let is_key_excluded = query.file_key.is_some_and(|key| self.keys.contains(&key));
        let candidate = ComparablePath::new(query.path);
        let is_unplaceable = candidate.is_device() || candidate.is_relative();
        let is_path_excluded = self
            .compiled
            .iter()
            .any(|(path, scope)| covers(path, *scope, &candidate));

        if is_rule_excluded {
            Some(ExclusionHit::Rule)
        } else if is_key_excluded {
            Some(ExclusionHit::FileKey)
        } else if is_unplaceable {
            Some(ExclusionHit::UnplaceablePath)
        } else if is_path_excluded {
            Some(ExclusionHit::Path)
        } else {
            None
        } // End of if is_rule_excluded.
    } // End of fn matching.
} // End of impl ExclusionList.

/// True when the exclusion `path` with `scope` covers `candidate`.
fn covers(path: &ComparablePath, scope: ExclusionScope, candidate: &ComparablePath) -> bool {
    match scope {
        ExclusionScope::Exact => path == candidate,
        ExclusionScope::Subtree => candidate.is_within(path),
    } // End of match scope.
} // End of fn covers.

/// Parses the `FileKey` display form `vvvvvvvvvvvvvvvv:ffff...` (16 and 32 hex digits).
///
/// # Errors
///
/// [`PlanError::Exclusions`] when the text is not that form.
pub fn parse_file_key(text: &str) -> Result<FileKey, PlanError> {
    let bad = || PlanError::Exclusions(format!("file key {text:?} is not volume:fileid hex"));
    let (volume_text, file_text) = text.split_once(':').ok_or_else(bad)?;
    let volume: u64 = u64::from_str_radix(volume_text, 16).map_err(|_| bad())?;
    let file: u128 = u128::from_str_radix(file_text, 16).map_err(|_| bad())?;

    Ok(FileKey {
        volume: candor_os::VolumeSerial(volume),
        file: candor_os::FileId(file),
    })
} // End of fn parse_file_key.
