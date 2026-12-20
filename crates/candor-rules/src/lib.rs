//! Cleanup rule schema, loader and validation.
//!
//! A rule file (TOML, see `/rules`) holds one [`RuleSet`]: each [`Rule`] names where it looks
//! ([`Detect`]), what must hold before acting ([`Preconditions`]), its [`RiskLevel`] (Safe,
//! Review or Advanced), the [`RuleAction`] it proposes and how the benefit is measured
//! ([`Measure`]). Display text is never stored here: `title`, `description` and `benefit` are
//! Fluent message ids defined in `i18n/en-US/rules.ftl`.
//!
//! - [`model`]: the serde and schemars types (unknown fields are rejected).
//! - [`load_rule_set`]: parses, validates against the generated JSON Schema, lints, and hashes
//!   the source bytes into a [`RuleSetHash`].
//! - [`validate`]: the lint (references required, Advanced only through `os-command`, roots
//!   only under known roots, no root in the protected areas, globs that compile).
//! - [`schema`]: the JSON Schema generated from the types.
//! - [`error`]: [`RuleSetError`], which lists every problem at once.
//!
//! This crate is pure: it reads no files and makes no OS calls.

#![forbid(unsafe_code)]

pub mod error;
pub mod model;
pub mod schema;
pub mod validate;

pub use error::{ProblemKind, RuleProblem, RuleSetError};
pub use model::{
    Detect, DetectKind, KnownRoot, Measure, MeasureExpected, MeasureVerify, Preconditions,
    Reference, RiskLevel, Rule, RuleAction, RuleProgram, RuleRoot, RuleSet, RuleSetHash, RuleSetId,
    RuleSetSource, SUPPORTED_SCHEMA,
};

/// Parses, schema-validates and lints one rule file.
///
/// The steps: TOML to a JSON value, the schema major check, the JSON Schema of
/// [`schema::rule_file_schema`] (every violation is a [`ProblemKind::Schema`] problem), the typed
/// parse, then [`validate::lint`]. The returned set carries the SHA-256 of `text`.
///
/// # Errors
///
/// [`RuleSetError::Parse`] for TOML syntax errors, [`RuleSetError::UnsupportedSchema`] for an
/// unknown schema major, and [`RuleSetError::Invalid`] listing every schema and lint problem.
pub fn load_rule_set(text: &str) -> Result<RuleSet, RuleSetError> {
    let document: serde_json::Value =
        toml::from_str(text).map_err(|error| RuleSetError::parse(&error))?;

    check_document_schema_version(&document)?;

    let schema_problems: Vec<RuleProblem> = schema::schema_problems(&document);
    let fits_schema = schema_problems.is_empty();

    if !fits_schema {
        return Err(RuleSetError::Invalid {
            problems: schema_problems,
        });
    } // End of if not fits_schema.

    let source: RuleSetSource =
        serde_json::from_value(document).map_err(|_| typed_parse_problem())?;

    validate::lint(&source)?;

    let hash: RuleSetHash = RuleSetHash::of_bytes(text.as_bytes());

    Ok(RuleSet::new(source, hash))
} // End of fn load_rule_set.

/// Refuses a document whose `schema` is a number other than [`SUPPORTED_SCHEMA`]; a missing or
/// non-numeric `schema` is left to the JSON Schema.
fn check_document_schema_version(document: &serde_json::Value) -> Result<(), RuleSetError> {
    let found: Option<u64> = document.get("schema").and_then(serde_json::Value::as_u64);

    match found {
        None => Ok(()),
        Some(number) => {
            let version: u32 = u32::try_from(number).unwrap_or(u32::MAX);

            validate::check_schema_version(version)
        }
    } // End of match found.
} // End of fn check_document_schema_version.

/// The error for a document the schema accepted but the typed parse refused.
fn typed_parse_problem() -> RuleSetError {
    let problem: RuleProblem = RuleProblem {
        rule_id: None,
        field: "/".to_owned(),
        kind: ProblemKind::Schema,
    };

    RuleSetError::Invalid {
        problems: vec![problem],
    }
} // End of fn typed_parse_problem.

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
schema = 1
ruleset = { id = "candor.test", version = "1.0.0" }
"#;

    #[test]
    fn loads_an_empty_rule_set_and_hashes_its_bytes() {
        let set: RuleSet = load_rule_set(MINIMAL).unwrap();

        assert!(set.rules().is_empty());
        assert_eq!(set.hash(), RuleSetHash::of_bytes(MINIMAL.as_bytes()));
    } // End of fn loads_an_empty_rule_set_and_hashes_its_bytes.

    #[test]
    fn refuses_another_schema_major_before_schema_validation() {
        let text: String = MINIMAL.replace("schema = 1", "schema = 2");
        let error: RuleSetError = load_rule_set(&text).unwrap_err();

        assert_eq!(error, RuleSetError::UnsupportedSchema { found: 2 });
    } // End of fn refuses_another_schema_major_before_schema_validation.

    #[test]
    fn reports_bad_toml_as_parse_error() {
        let error: RuleSetError = load_rule_set("schema = ").unwrap_err();

        assert!(matches!(error, RuleSetError::Parse { .. }));
    } // End of fn reports_bad_toml_as_parse_error.

    #[test]
    fn reports_every_schema_error() {
        let text: String = format!("{MINIMAL}\nextra = 1\nmore = 2\n");
        let error: RuleSetError = load_rule_set(&text).unwrap_err();
        let RuleSetError::Invalid { problems } = error else {
            panic!("expected Invalid, got {error:?}");
        }; // End of let-else problems.

        assert!(
            problems
                .iter()
                .all(|problem| problem.kind == ProblemKind::Schema)
        );
        assert!(!problems.is_empty());
    } // End of fn reports_every_schema_error.
} // End of mod tests.
