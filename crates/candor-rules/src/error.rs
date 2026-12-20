//! The loader's error: every problem in a file is listed, not only the first.

/// Why a rule file was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RuleSetError {
    /// The TOML could not be parsed.
    #[error("rule file is not valid TOML at byte {offset:?}: {detail}")]
    Parse {
        /// Byte offset of the error, when known.
        offset: Option<usize>,
        /// The parser's description (for maintainers; users see a Fluent message).
        detail: String,
    },
    /// The schema major version is not the one this build reads.
    #[error("rule file schema {found} is not supported")]
    UnsupportedSchema {
        /// The version found.
        found: u32,
    },
    /// The file parsed but breaks the schema or the lint.
    #[error("rule file has {} problem(s)", problems.len())]
    Invalid {
        /// Every problem found.
        problems: Vec<RuleProblem>,
    },
} // End of enum RuleSetError.

impl RuleSetError {
    /// Builds [`RuleSetError::Parse`] from a TOML error.
    #[must_use]
    pub fn parse(error: &toml::de::Error) -> Self {
        let offset: Option<usize> = error.span().map(|span| span.start);
        let detail: String = error.message().to_owned();

        Self::Parse { offset, detail }
    } // End of fn parse.
} // End of impl RuleSetError.

/// One problem in a rule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProblem {
    /// The rule's id, or `None` for a file-level problem.
    pub rule_id: Option<String>,
    /// The field path, for example `detect.roots[0]`.
    pub field: String,
    /// The problem class (each maps to a `rules-problem-...` Fluent id).
    pub kind: ProblemKind,
} // End of struct RuleProblem.

/// The class of a rule problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProblemKind {
    /// The JSON Schema refused the value.
    Schema,
    /// A rule has no reference.
    MissingReference,
    /// An Advanced rule does not use `os-command`.
    AdvancedWithoutOsCommand,
    /// An `os-command` rule is not Advanced.
    OsCommandNotAdvanced,
    /// A root is not `{env:...}` or `{known:...}` plus a relative suffix.
    BadRoot,
    /// A root lies in the protected areas.
    ProtectedRoot,
    /// A glob does not compile.
    BadGlob,
    /// `follow_reparse_points` is true.
    FollowsReparsePoints,
    /// `skip_cloud_placeholders` is false.
    HydratesCloudFiles,
    /// A version is not `MAJOR.MINOR.PATCH`.
    BadVersion,
    /// Two rules share an id.
    DuplicateId,
    /// A text field is not a `rules-` message id.
    BadMessageId,
    /// A file-matching rule has no roots, or a non-file rule has roots.
    RootsDoNotFitKind,
} // End of enum ProblemKind.

impl ProblemKind {
    /// The kebab-case suffix of the Fluent id `rules-problem-<suffix>`.
    #[must_use]
    pub fn id_suffix(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::MissingReference => "missing-reference",
            Self::AdvancedWithoutOsCommand => "advanced-without-os-command",
            Self::OsCommandNotAdvanced => "os-command-not-advanced",
            Self::BadRoot => "bad-root",
            Self::ProtectedRoot => "protected-root",
            Self::BadGlob => "bad-glob",
            Self::FollowsReparsePoints => "follows-reparse-points",
            Self::HydratesCloudFiles => "hydrates-cloud-files",
            Self::BadVersion => "bad-version",
            Self::DuplicateId => "duplicate-id",
            Self::BadMessageId => "bad-message-id",
            Self::RootsDoNotFitKind => "roots-do-not-fit-kind",
        } // End of match self.
    } // End of fn id_suffix.
} // End of impl ProblemKind.
