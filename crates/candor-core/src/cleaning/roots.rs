//! Rule roots (`{env:NAME}suffix`, `{known:Folder}suffix`) resolved to absolute folders.
//!
//! Resolution never guesses: an unset or relative environment variable, an unparsable root or
//! a known folder the OS cannot resolve becomes a [`Limitation`] and the root is not walked.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use candor_os::{
    KnownFolder, KnownFolders, Limitation, LimitationSeverity, Message, OsError, ToMessage,
};
use candor_rules::{KnownRoot, Rule, RuleRoot};

/// Message id: a rule root could not be resolved (what).
const ROOT_UNRESOLVED: &str = "plan-limitation-root-unresolved";
/// Message id: the environment variable is not set (why).
const ENV_NOT_SET: &str = "plan-limitation-env-not-set";
/// Message id: the environment variable is not an absolute path (why).
const ENV_NOT_ABSOLUTE: &str = "plan-limitation-env-not-absolute";
/// Message id: the root text is not a valid root form (why).
const ROOT_BAD_FORM: &str = "plan-limitation-root-bad-form";

/// A rule root resolved to its base folder and its full path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoot {
    /// The known folder or environment value the root starts from.
    pub base: PathBuf,
    /// `base` plus the relative suffix.
    pub path: PathBuf,
} // End of struct ResolvedRoot.

/// Why a root could not be resolved.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RootError {
    /// The root text is neither `{env:...}` nor `{known:...}` with a safe suffix.
    #[error("root {0:?} is not a valid root form")]
    BadForm(String),
    /// The environment variable is not set.
    #[error("environment variable {0} is not set")]
    EnvNotSet(String),
    /// The environment variable does not hold an absolute path.
    #[error("environment variable {0} is not an absolute path")]
    EnvNotAbsolute(String),
    /// The OS could not resolve the known folder.
    #[error(transparent)]
    KnownFolder(#[from] OsError),
} // End of enum RootError.

impl ToMessage for RootError {
    fn to_message(&self) -> Message {
        match self {
            Self::BadForm(text) => Message::new(ROOT_BAD_FORM).with_arg("root", text.clone()),
            Self::EnvNotSet(name) => Message::new(ENV_NOT_SET).with_arg("name", name.clone()),
            Self::EnvNotAbsolute(name) => {
                Message::new(ENV_NOT_ABSOLUTE).with_arg("name", name.clone())
            }
            Self::KnownFolder(error) => error.to_message(),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for RootError.

/// The OS known folder behind a rule's known root.
#[must_use]
pub fn known_folder_of(root: KnownRoot) -> KnownFolder {
    match root {
        KnownRoot::Profile => KnownFolder::Profile,
        KnownRoot::LocalAppData => KnownFolder::LocalAppData,
        KnownRoot::RoamingAppData => KnownFolder::RoamingAppData,
        KnownRoot::Downloads => KnownFolder::Downloads,
        KnownRoot::Temp => KnownFolder::Temp,
        KnownRoot::ProgramData => KnownFolder::ProgramData,
        KnownRoot::Windows => KnownFolder::Windows,
    } // End of match root.
} // End of fn known_folder_of.

/// Resolves one parsed root.
///
/// # Errors
///
/// [`RootError`] when the variable is unset or relative, or the known folder fails.
pub fn resolve_root(
    root: &RuleRoot,
    folders: &dyn KnownFolders,
) -> Result<ResolvedRoot, RootError> {
    let (base, suffix): (PathBuf, &str) = match root {
        RuleRoot::Env { name, suffix } => (env_base(name, folders)?, suffix.as_str()),
        RuleRoot::Known { folder, suffix } => {
            (folders.path(known_folder_of(*folder))?, suffix.as_str())
        }
    }; // End of match root.
    let path: PathBuf = join_suffix(&base, suffix);

    Ok(ResolvedRoot { base, path })
} // End of fn resolve_root.

/// Resolves a root from its text form.
///
/// # Errors
///
/// [`RootError::BadForm`] for text that does not parse, else as [`resolve_root`].
pub fn resolve_root_text(
    text: &str,
    folders: &dyn KnownFolders,
) -> Result<ResolvedRoot, RootError> {
    let parsed: RuleRoot = candor_rules::validate::parse_root(text)
        .ok_or_else(|| RootError::BadForm(text.to_owned()))?;

    resolve_root(&parsed, folders)
} // End of fn resolve_root_text.

/// Every root of `rule` that resolves, plus one limitation per root that does not.
#[must_use]
pub fn resolve_rule_roots(
    rule: &Rule,
    folders: &dyn KnownFolders,
) -> (Vec<ResolvedRoot>, Vec<Limitation>) {
    let mut resolved: Vec<ResolvedRoot> = Vec::with_capacity(rule.detect.roots.len());
    let mut limitations: Vec<Limitation> = Vec::new();

    for text in &rule.detect.roots {
        match resolve_root_text(text, folders) {
            Ok(root) => resolved.push(root),
            Err(error) => limitations.push(unresolved_limitation(rule, text, &error)),
        } // End of match resolve_root_text.
    } // End of for text.

    (resolved, limitations)
} // End of fn resolve_rule_roots.

/// Appends a relative suffix written with `\` or `/` separators, one component at a time.
#[must_use]
pub fn join_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut path: PathBuf = base.to_path_buf();

    for part in suffix.split(['\\', '/']).filter(|part| !part.is_empty()) {
        path.push(part);
    } // End of for part.

    path
} // End of fn join_suffix.

/// The value of `name` when it is an absolute path.
fn env_base(name: &str, folders: &dyn KnownFolders) -> Result<PathBuf, RootError> {
    let value: OsString = folders
        .env_var(OsString::from(name).as_os_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| RootError::EnvNotSet(name.to_owned()))?;
    let path = PathBuf::from(value);
    let is_absolute = has_volume_prefix(&path);

    if is_absolute {
        Ok(path)
    } else {
        Err(RootError::EnvNotAbsolute(name.to_owned()))
    } // End of if is_absolute.
} // End of fn env_base.

/// True when `path` starts with a drive, share or verbatim prefix and a root (Windows), or a
/// root (elsewhere): a relative value is never resolved against the current folder.
fn has_volume_prefix(path: &Path) -> bool {
    let mut components = path.components();
    let first: Option<Component<'_>> = components.next();

    match first {
        Some(Component::Prefix(_)) => path.has_root(),
        Some(Component::RootDir) => !cfg!(windows),
        _ => false,
    } // End of match first.
} // End of fn has_volume_prefix.

/// The limitation for one root that did not resolve.
fn unresolved_limitation(rule: &Rule, text: &str, error: &RootError) -> Limitation {
    let what: Message = Message::new(ROOT_UNRESOLVED)
        .with_arg("rule", rule.id.clone())
        .with_arg("root", text.to_owned());

    Limitation::new(what, error.to_message(), LimitationSeverity::Partial)
} // End of fn unresolved_limitation.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_testkit::fakes::FakeKnownFolders;

    fn base() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"D:\sandbox")
        } else {
            PathBuf::from("/sandbox")
        }
    } // End of fn base.

    #[test]
    fn known_root_joins_its_suffix() {
        let folders = FakeKnownFolders::under(&base());
        let root: ResolvedRoot = resolve_root_text(r"{known:LocalAppData}\CrashDumps", &folders)
            .expect("known folder resolves");

        assert_eq!(root.path, root.base.join("CrashDumps"));
        assert!(root.base.ends_with("Local"));
    } // End of fn known_root_joins_its_suffix.

    #[test]
    fn unset_and_relative_env_vars_are_refused_not_guessed() {
        let folders = FakeKnownFolders::under(&base()).with_env("REL", "relative\\dir");

        assert!(matches!(
            resolve_root_text("{env:NOPE}", &folders),
            Err(RootError::EnvNotSet(_))
        ));
        assert!(matches!(
            resolve_root_text("{env:REL}", &folders),
            Err(RootError::EnvNotAbsolute(_))
        ));
        assert!(matches!(
            resolve_root_text("C:\\Temp", &folders),
            Err(RootError::BadForm(_))
        ));
        assert!(resolve_root_text("{env:TEMP}", &folders).is_ok());
    } // End of fn unset_and_relative_env_vars_are_refused_not_guessed.

    #[test]
    fn every_known_root_maps_to_its_folder() {
        let pairs: [(KnownRoot, KnownFolder); 7] = [
            (KnownRoot::Profile, KnownFolder::Profile),
            (KnownRoot::LocalAppData, KnownFolder::LocalAppData),
            (KnownRoot::RoamingAppData, KnownFolder::RoamingAppData),
            (KnownRoot::Downloads, KnownFolder::Downloads),
            (KnownRoot::Temp, KnownFolder::Temp),
            (KnownRoot::ProgramData, KnownFolder::ProgramData),
            (KnownRoot::Windows, KnownFolder::Windows),
        ];

        for (root, folder) in pairs {
            assert_eq!(known_folder_of(root), folder);
        } // End of for pairs.
    } // End of fn every_known_root_maps_to_its_folder.
} // End of mod tests.
