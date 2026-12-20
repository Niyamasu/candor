//! The lint run after parsing: what the schema alone cannot say.
//!
//! [`lint`] checks every rule and returns every problem at once: semantic versions, unique ids,
//! `rules-` message ids, sources with an `https` URL, Advanced if and only if `os-command`,
//! roots that parse and fit the [`DetectKind`], roots outside the protected areas, globs that
//! compile, reparse points never followed and cloud placeholders always skipped.

use std::collections::HashMap;

use crate::error::{ProblemKind, RuleProblem, RuleSetError};
use crate::model::{
    DetectKind, KnownRoot, Reference, RiskLevel, Rule, RuleAction, RuleRoot, RuleSetSource,
    SUPPORTED_SCHEMA,
};

/// A cache folder under a protected known folder that a file rule may still name as a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AllowedCacheFolder {
    /// The protected known folder (`ProgramData` or `Windows`).
    pub folder: KnownRoot,
    /// The relative suffix of the cache folder, `\`-separated, compared case-insensitively.
    pub suffix: &'static str,
} // End of struct AllowedCacheFolder.

/// The cache folders under `%ProgramData%` or `%SystemRoot%` that file rules may name.
///
/// Phase 2 ships no file rule in those areas (every Windows-owned item goes through an OS tool),
/// so the list is empty; an entry added here must also be passed to the executor's
/// protected-path policy (`ProtectedPaths::with_allowed_cache_folder`).
pub const ALLOWED_CACHE_FOLDERS: &[AllowedCacheFolder] = &[];

/// Environment variables whose folders are protected areas; a `{env:...}` root may not use them.
const PROTECTED_ENV_NAMES: &[&str] = &[
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramData",
    "ALLUSERSPROFILE",
    "ProgramFiles",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramW6432",
    "PUBLIC",
];

/// The URL scheme every reference must use.
const REFERENCE_SCHEME: &str = "https://";

/// The prefix of every rule message id.
const MESSAGE_PREFIX: &str = "rules-";

/// The longest version component accepted (keeps the check bounded on fuzzed input).
const MAX_VERSION_DIGITS: usize = 9;

/// Refuses schema majors other than [`SUPPORTED_SCHEMA`].
///
/// # Errors
///
/// [`RuleSetError::UnsupportedSchema`].
pub fn check_schema_version(found: u32) -> Result<(), RuleSetError> {
    let is_supported = found == SUPPORTED_SCHEMA;

    if is_supported {
        Ok(())
    } else {
        Err(RuleSetError::UnsupportedSchema { found })
    } // End of if is_supported.
} // End of fn check_schema_version.

/// Lints every rule and returns all problems at once.
///
/// # Errors
///
/// [`RuleSetError::Invalid`] when any rule breaks a lint.
pub fn lint(source: &RuleSetSource) -> Result<(), RuleSetError> {
    lint_with(source, ALLOWED_CACHE_FOLDERS)
} // End of fn lint.

/// [`lint`] with an explicit cache-folder allow-list (tests pass their own).
fn lint_with(source: &RuleSetSource, allowed: &[AllowedCacheFolder]) -> Result<(), RuleSetError> {
    let mut problems: Vec<RuleProblem> = Vec::new();

    check_ruleset_version(source, &mut problems);
    check_duplicate_ids(source, &mut problems);

    for rule in &source.rules {
        lint_rule(rule, allowed, &mut problems);
    } // End of for rule.

    let is_clean = problems.is_empty();

    if is_clean {
        Ok(())
    } else {
        Err(RuleSetError::Invalid { problems })
    } // End of if is_clean.
} // End of fn lint_with.

/// Adds the problems of one rule.
fn lint_rule(rule: &Rule, allowed: &[AllowedCacheFolder], problems: &mut Vec<RuleProblem>) {
    check_rule_version(rule, problems);
    check_message_ids(rule, problems);
    check_references(rule, problems);
    check_risk_matches_action(rule, problems);
    check_safety_flags(rule, problems);
    check_roots(rule, allowed, problems);
    check_globs(rule, problems);
} // End of fn lint_rule.

/// The rule set's own version must be `MAJOR.MINOR.PATCH`.
fn check_ruleset_version(source: &RuleSetSource, problems: &mut Vec<RuleProblem>) {
    let is_valid = is_semver(&source.ruleset.version);

    if !is_valid {
        problems.push(RuleProblem {
            rule_id: None,
            field: "ruleset.version".to_owned(),
            kind: ProblemKind::BadVersion,
        });
    } // End of if not is_valid.
} // End of fn check_ruleset_version.

/// Every id after its first use is a duplicate.
fn check_duplicate_ids(source: &RuleSetSource, problems: &mut Vec<RuleProblem>) {
    let mut seen: HashMap<&str, usize> = HashMap::with_capacity(source.rules.len());

    for rule in &source.rules {
        let count: &mut usize = seen.entry(rule.id.as_str()).or_insert(0);
        *count = count.saturating_add(1);
        let is_duplicate = *count > 1;

        if is_duplicate {
            problems.push(problem(rule, "id", ProblemKind::DuplicateId));
        } // End of if is_duplicate.
    } // End of for rule.
} // End of fn check_duplicate_ids.

/// The rule's version must be `MAJOR.MINOR.PATCH`.
fn check_rule_version(rule: &Rule, problems: &mut Vec<RuleProblem>) {
    let is_valid = is_semver(&rule.version);

    if !is_valid {
        problems.push(problem(rule, "version", ProblemKind::BadVersion));
    } // End of if not is_valid.
} // End of fn check_rule_version.

/// `title`, `description` and `benefit` must be `rules-` Fluent ids.
fn check_message_ids(rule: &Rule, problems: &mut Vec<RuleProblem>) {
    let fields: [(&str, &str); 3] = [
        ("title", rule.title.as_str()),
        ("description", rule.description.as_str()),
        ("benefit", rule.benefit.as_str()),
    ];

    for (field, id) in fields {
        let is_valid = is_rules_message_id(id);

        if !is_valid {
            problems.push(problem(rule, field, ProblemKind::BadMessageId));
        } // End of if not is_valid.
    } // End of for field.
} // End of fn check_message_ids.

/// At least one reference, each with an `https` URL.
fn check_references(rule: &Rule, problems: &mut Vec<RuleProblem>) {
    let has_references = !rule.references.is_empty();

    if !has_references {
        problems.push(problem(rule, "references", ProblemKind::MissingReference));
    } // End of if not has_references.

    for (index, reference) in rule.references.iter().enumerate() {
        let is_valid = is_https_reference(reference);

        if !is_valid {
            let field: String = format!("references[{index}].url");
            problems.push(problem(rule, &field, ProblemKind::MissingReference));
        } // End of if not is_valid.
    } // End of for reference.
} // End of fn check_references.

/// Advanced if and only if the action is `os-command`.
fn check_risk_matches_action(rule: &Rule, problems: &mut Vec<RuleProblem>) {
    let is_os_command = matches!(rule.action, RuleAction::OsCommand { .. });
    let is_advanced = rule.risk == RiskLevel::Advanced;
    let is_advanced_without_command = is_advanced && !is_os_command;
    let is_command_not_advanced = is_os_command && !is_advanced;

    if is_advanced_without_command {
        problems.push(problem(
            rule,
            "action",
            ProblemKind::AdvancedWithoutOsCommand,
        ));
    } // End of if is_advanced_without_command.

    if is_command_not_advanced {
        problems.push(problem(rule, "risk", ProblemKind::OsCommandNotAdvanced));
    } // End of if is_command_not_advanced.
} // End of fn check_risk_matches_action.

/// Reparse points are never followed and cloud placeholders are always skipped.
fn check_safety_flags(rule: &Rule, problems: &mut Vec<RuleProblem>) {
    let follows_reparse_points = rule.detect.follow_reparse_points;
    let hydrates_cloud_files = !rule.preconditions.skip_cloud_placeholders;

    if follows_reparse_points {
        problems.push(problem(
            rule,
            "detect.follow_reparse_points",
            ProblemKind::FollowsReparsePoints,
        ));
    } // End of if follows_reparse_points.

    if hydrates_cloud_files {
        problems.push(problem(
            rule,
            "preconditions.skip_cloud_placeholders",
            ProblemKind::HydratesCloudFiles,
        ));
    } // End of if hydrates_cloud_files.
} // End of fn check_safety_flags.

/// Roots parse, fit the detect kind and stay out of the protected areas.
fn check_roots(rule: &Rule, allowed: &[AllowedCacheFolder], problems: &mut Vec<RuleProblem>) {
    let has_roots = !rule.detect.roots.is_empty();
    let wants_roots = rule.detect.kind != DetectKind::None;
    let roots_fit_kind = has_roots == wants_roots;

    if !roots_fit_kind {
        problems.push(problem(
            rule,
            "detect.roots",
            ProblemKind::RootsDoNotFitKind,
        ));
    } // End of if not roots_fit_kind.

    for (index, text) in rule.detect.roots.iter().enumerate() {
        let field: String = format!("detect.roots[{index}]");
        let parsed: Option<RuleRoot> = parse_root(text);

        match parsed {
            None => problems.push(problem(rule, &field, ProblemKind::BadRoot)),
            Some(root) => {
                let is_protected = is_protected_root(rule, &root, allowed);

                if is_protected {
                    problems.push(problem(rule, &field, ProblemKind::ProtectedRoot));
                } // End of if is_protected.
            }
        } // End of match parsed.
    } // End of for text.
} // End of fn check_roots.

/// Every include, exclude and marker glob compiles.
fn check_globs(rule: &Rule, problems: &mut Vec<RuleProblem>) {
    let lists: [(&str, &[String]); 3] = [
        ("detect.include", &rule.detect.include),
        ("detect.exclude", &rule.detect.exclude),
        ("detect.markers", &rule.detect.markers),
    ];

    for (name, globs) in lists {
        for (index, glob) in globs.iter().enumerate() {
            let compiles = globset::Glob::new(glob).is_ok();

            if !compiles {
                let field: String = format!("{name}[{index}]");
                problems.push(problem(rule, &field, ProblemKind::BadGlob));
            } // End of if not compiles.
        } // End of for glob.
    } // End of for name.
} // End of fn check_globs.

/// True when `root` reaches a protected area for this rule.
///
/// Report-only rules may look anywhere (they never act). File rules may not start under
/// `%SystemRoot%` or `%ProgramData%` unless the root is an allowed cache folder, may not use an
/// environment variable that names a protected folder, and build-folder rules may not start
/// in `%APPDATA%` or in `%LOCALAPPDATA%` at or above `Programs` (installed apps).
fn is_protected_root(rule: &Rule, root: &RuleRoot, allowed: &[AllowedCacheFolder]) -> bool {
    'done: {
        let is_report_only = matches!(rule.action, RuleAction::ReportOnly);

        if is_report_only {
            break 'done false;
        } // End of if is_report_only.

        match root {
            RuleRoot::Env { name, .. } => is_protected_env_name(name),
            RuleRoot::Known { folder, suffix } => {
                let is_build_rule = rule.detect.kind == DetectKind::ProjectArtifact;
                let is_system_area = is_system_area(*folder, suffix, allowed);
                let is_program_area = is_build_rule && is_installed_program_area(*folder, suffix);

                is_system_area || is_program_area
            }
        } // End of match root.
    } // End of block 'done.
} // End of fn is_protected_root.

/// True for `%SystemRoot%` and `%ProgramData%` roots that are not an allowed cache folder.
fn is_system_area(folder: KnownRoot, suffix: &str, allowed: &[AllowedCacheFolder]) -> bool {
    let is_protected_folder = matches!(folder, KnownRoot::Windows | KnownRoot::ProgramData);
    let is_allowed = allowed
        .iter()
        .any(|entry| entry.folder == folder && is_same_or_under(suffix, entry.suffix));

    is_protected_folder && !is_allowed
} // End of fn is_system_area.

/// True for `%APPDATA%`, and for `%LOCALAPPDATA%` roots that contain or are under `Programs`.
fn is_installed_program_area(folder: KnownRoot, suffix: &str) -> bool {
    match folder {
        KnownRoot::RoamingAppData => true,
        KnownRoot::LocalAppData => {
            let contains_programs = path_parts(suffix).next().is_none();
            let is_under_programs = is_same_or_under(suffix, "Programs");

            contains_programs || is_under_programs
        }
        KnownRoot::Profile
        | KnownRoot::Downloads
        | KnownRoot::Temp
        | KnownRoot::ProgramData
        | KnownRoot::Windows => false,
    } // End of match folder.
} // End of fn is_installed_program_area.

/// True when the variable names a protected folder (case-insensitive, like Windows).
fn is_protected_env_name(name: &str) -> bool {
    PROTECTED_ENV_NAMES
        .iter()
        .any(|protected| protected.eq_ignore_ascii_case(name))
} // End of fn is_protected_env_name.

/// True when `suffix` equals `base` or lies under it, component by component, ignoring case.
fn is_same_or_under(suffix: &str, base: &str) -> bool {
    let mut suffix_parts = path_parts(suffix);
    let mut matches_base = true;

    for base_part in path_parts(base) {
        let suffix_part: Option<&str> = suffix_parts.next();
        let is_same_part = suffix_part.is_some_and(|part| part.eq_ignore_ascii_case(base_part));

        if !is_same_part {
            matches_base = false;
            break;
        } // End of if not is_same_part.
    } // End of for base_part.

    matches_base
} // End of fn is_same_or_under.

/// The non-empty components of a `\` or `/` separated relative path.
fn path_parts(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\\', '/']).filter(|part| !part.is_empty())
} // End of fn path_parts.

/// True for `MAJOR.MINOR.PATCH` with decimal components and no leading zeros.
fn is_semver(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    let has_three_parts = parts.len() == 3;

    has_three_parts && parts.iter().all(|part| is_version_number(part))
} // End of fn is_semver.

/// True for one semver number: digits only, no leading zero unless it is `0`, bounded length.
fn is_version_number(part: &str) -> bool {
    let is_digits = !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let has_leading_zero = part.len() > 1 && part.starts_with('0');
    let is_bounded = part.len() <= MAX_VERSION_DIGITS;

    is_digits && !has_leading_zero && is_bounded
} // End of fn is_version_number.

/// True for `rules-` followed by lowercase ASCII letters, digits and single dashes.
fn is_rules_message_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix(MESSAGE_PREFIX) else {
        return false;
    }; // End of let-else rest.

    let has_body = !rest.is_empty();
    let has_valid_chars = rest
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let has_clean_dashes = !rest.starts_with('-') && !rest.ends_with('-') && !rest.contains("--");

    has_body && has_valid_chars && has_clean_dashes
} // End of fn is_rules_message_id.

/// True when the reference URL is `https://` with a host after it.
fn is_https_reference(reference: &Reference) -> bool {
    let host_and_path: Option<&str> = reference.url.strip_prefix(REFERENCE_SCHEME);

    host_and_path.is_some_and(is_url_host_present)
} // End of fn is_https_reference.

/// True when the text after the scheme starts with a non-empty host without whitespace.
fn is_url_host_present(rest: &str) -> bool {
    let host: &str = rest.split('/').next().unwrap_or_default();
    let has_host = !host.is_empty();
    let has_whitespace = host.contains(char::is_whitespace);

    has_host && !has_whitespace
} // End of fn is_url_host_present.

/// Builds one problem for `rule`.
fn problem(rule: &Rule, field: &str, kind: ProblemKind) -> RuleProblem {
    RuleProblem {
        rule_id: Some(rule.id.clone()),
        field: field.to_owned(),
        kind,
    }
} // End of fn problem.

/// Parses `{env:NAME}suffix` or `{known:Folder}suffix`; `None` when the text is neither or the
/// suffix is absolute or climbs with `..`.
#[must_use]
pub fn parse_root(text: &str) -> Option<RuleRoot> {
    let rest: &str = text.strip_prefix('{')?;
    let (base, suffix) = rest.split_once('}')?;
    let is_safe_suffix = is_relative_suffix(suffix);

    if !is_safe_suffix {
        return None;
    } // End of if not is_safe_suffix.

    let suffix: String = suffix.trim_start_matches(['\\', '/']).to_owned();

    if let Some(name) = base.strip_prefix("env:") {
        let is_valid_name =
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');

        return is_valid_name.then(|| RuleRoot::Env {
            name: name.to_owned(),
            suffix,
        });
    } // End of if env root.

    let folder: KnownRoot = known_root(base.strip_prefix("known:")?)?;

    Some(RuleRoot::Known { folder, suffix })
} // End of fn parse_root.

/// True when `suffix` is empty or relative with no `..` and no drive or UNC prefix.
fn is_relative_suffix(suffix: &str) -> bool {
    let trimmed: &str = suffix.trim_start_matches(['\\', '/']);
    let has_parent = trimmed.split(['\\', '/']).any(|part| part == "..");
    let has_drive = trimmed.contains(':');
    let starts_unc = suffix.starts_with("\\\\") || suffix.starts_with("//");

    !has_parent && !has_drive && !starts_unc
} // End of fn is_relative_suffix.

/// Maps a `{known:...}` name to its [`KnownRoot`].
fn known_root(name: &str) -> Option<KnownRoot> {
    match name {
        "Profile" => Some(KnownRoot::Profile),
        "LocalAppData" => Some(KnownRoot::LocalAppData),
        "RoamingAppData" => Some(KnownRoot::RoamingAppData),
        "Downloads" => Some(KnownRoot::Downloads),
        "Temp" => Some(KnownRoot::Temp),
        "ProgramData" => Some(KnownRoot::ProgramData),
        "Windows" => Some(KnownRoot::Windows),
        _ => None,
    } // End of match name.
} // End of fn known_root.

#[cfg(test)]
#[path = "validate_tests.rs"]
mod tests;
