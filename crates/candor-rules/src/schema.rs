//! The JSON Schema of rule files, generated from the Rust types with schemars.
//!
//! `rules/schema/rules.schema.json` is this output, committed; a test keeps the two equal, and
//! CI validates every file in `/rules` against it. [`schema_problems`] runs the same check at
//! load time, before the typed parse.

use std::sync::OnceLock;

use jsonschema::Validator;
use serde_json::Value;

use crate::error::{ProblemKind, RuleProblem};
use crate::model::RuleSetSource;

/// The field reported when the generated schema itself cannot be compiled.
const SCHEMA_FIELD: &str = "$schema";

/// The JSON Schema of a rule file.
#[must_use]
pub fn rule_file_schema() -> Value {
    let schema: schemars::Schema = schemars::schema_for!(RuleSetSource);

    schema.to_value()
} // End of fn rule_file_schema.

/// Every place where `value` (a rule file converted from TOML) breaks the rule schema.
///
/// Each problem has kind [`ProblemKind::Schema`], the JSON Pointer of the offending value as its
/// field (`/` for the document) and the rule's id when the pointer is inside `/rule/<n>`.
#[must_use]
pub fn schema_problems(value: &Value) -> Vec<RuleProblem> {
    let Some(validator) = compiled_validator() else {
        return vec![RuleProblem {
            rule_id: None,
            field: SCHEMA_FIELD.to_owned(),
            kind: ProblemKind::Schema,
        }];
    }; // End of let-else validator.

    validator
        .iter_errors(value)
        .map(|error| schema_problem(value, error.instance_path().as_str()))
        .collect()
} // End of fn schema_problems.

/// The validator for [`rule_file_schema`], compiled once per process.
fn compiled_validator() -> Option<&'static Validator> {
    static VALIDATOR: OnceLock<Option<Validator>> = OnceLock::new();

    VALIDATOR
        .get_or_init(|| jsonschema::validator_for(&rule_file_schema()).ok())
        .as_ref()
} // End of fn compiled_validator.

/// One schema problem at `pointer`.
fn schema_problem(document: &Value, pointer: &str) -> RuleProblem {
    let is_document = pointer.is_empty();
    let field: String = if is_document {
        "/".to_owned()
    } else {
        pointer.to_owned()
    }; // End of if is_document.
    let rule_id: Option<String> = rule_id_at(document, pointer);

    RuleProblem {
        rule_id,
        field,
        kind: ProblemKind::Schema,
    }
} // End of fn schema_problem.

/// The `id` of the rule that `pointer` points into, when it is `/rule/<n>/...` and that rule
/// has a string id.
fn rule_id_at(document: &Value, pointer: &str) -> Option<String> {
    let mut parts = pointer.split('/').skip(1);
    let is_rule_list = parts.next() == Some("rule");

    if !is_rule_list {
        return None;
    } // End of if not is_rule_list.

    let index: usize = parts.next()?.parse().ok()?;
    let id: &str = document.get("rule")?.get(index)?.get("id")?.as_str()?;

    Some(id.to_owned())
} // End of fn rule_id_at.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_schema_compiles() {
        assert!(compiled_validator().is_some());
    } // End of fn generated_schema_compiles.

    #[test]
    fn unknown_field_is_a_schema_problem_with_rule_id() {
        let document: Value = serde_json::json!({
            "schema": 1,
            "ruleset": { "id": "x", "version": "1.0.0" },
            "rule": [{ "id": "a.b", "surprise": true }],
        });
        let problems: Vec<RuleProblem> = schema_problems(&document);

        assert!(!problems.is_empty());
        assert!(
            problems
                .iter()
                .all(|problem| problem.kind == ProblemKind::Schema)
        );
        assert!(
            problems
                .iter()
                .any(|problem| problem.rule_id.as_deref() == Some("a.b"))
        );
    } // End of fn unknown_field_is_a_schema_problem_with_rule_id.

    #[test]
    fn missing_ruleset_is_reported_at_document_level() {
        let document: Value = serde_json::json!({ "schema": 1 });
        let problems: Vec<RuleProblem> = schema_problems(&document);

        assert!(problems.iter().any(|problem| problem.field == "/"));
    } // End of fn missing_ruleset_is_reported_at_document_level.
} // End of mod tests.
