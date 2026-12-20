//! Phase 2 policy gates of `cargo xtask ci`:
//!
//! - rule-file schema: `rules/schema/rules.schema.json` equals the schema generated from the
//!   Rust model (`cargo run -p candor-rules --example print_schema`), so the file CI validates
//!   every rule file against cannot drift from the loader. The validation of each rule file
//!   itself runs in the test step (`candor-rules` `tests/rule_files.rs`).
//! - dependency table: every third-party crate in `[workspace.dependencies]` has a row in
//!   `docs/DEPENDENCIES.md`.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::run::{self, XtaskError};

/// The committed rule-file schema, relative to the workspace root.
const RULE_SCHEMA_FILE: &str = "rules/schema/rules.schema.json";
/// The dependency table, relative to the workspace root.
const DEPENDENCIES_FILE: &str = "docs/DEPENDENCIES.md";

/// Fails when the committed rule-file schema differs from the generated one.
pub fn check_rule_schema() -> Result<(), XtaskError> {
    let cargo: String = run::cargo();
    let generated_text: String = run::capture(
        &cargo,
        &[
            "run",
            "--quiet",
            "-p",
            "candor-rules",
            "--example",
            "print_schema",
        ],
    )?;
    let committed_path: PathBuf = run::workspace_root().join(RULE_SCHEMA_FILE);
    let committed_text: String = read(&committed_path)?;
    let generated: Value = parse_json(&generated_text, "print_schema output")?;
    let committed: Value = parse_json(&committed_text, RULE_SCHEMA_FILE)?;
    let violations: Vec<String> = if generated == committed {
        Vec::new()
    } else {
        vec![format!(
            "{RULE_SCHEMA_FILE} differs from the schema of the Rust model; regenerate it with \
             `cargo run -p candor-rules --example print_schema`"
        )]
    }; // End of if generated == committed.

    finish("rule-file schema", violations)
} // End of fn check_rule_schema.

/// Fails when a third-party workspace dependency has no row in `docs/DEPENDENCIES.md`.
pub fn check_dependency_rows() -> Result<(), XtaskError> {
    let root: PathBuf = run::workspace_root();
    let manifest: String = read(&root.join("Cargo.toml"))?;
    let table: String = read(&root.join(DEPENDENCIES_FILE))?;
    let violations: Vec<String> = third_party_dependencies(&manifest)
        .into_iter()
        .filter(|name| !has_row(&table, name))
        .map(|name| format!("{name} has no row in {DEPENDENCIES_FILE}"))
        .collect();

    finish("dependency table", violations)
} // End of fn check_dependency_rows.

/// The names in `[workspace.dependencies]` that are not path (workspace) crates.
fn third_party_dependencies(manifest: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut is_in_table = false;

    for line in manifest.lines() {
        let trimmed: &str = line.trim();
        let is_header = trimmed.starts_with('[');

        if is_header {
            is_in_table = trimmed == "[workspace.dependencies]";
            continue;
        } // End of if is_header.

        let is_entry = is_in_table && !trimmed.starts_with('#') && trimmed.contains('=');
        let is_path_crate = trimmed.contains("path =");

        let is_third_party = is_entry && !is_path_crate;

        if is_third_party && let Some((name, _)) = trimmed.split_once('=') {
            names.push(name.trim().to_owned());
        } // End of if is_third_party.
    } // End of for line.

    names
} // End of fn third_party_dependencies.

/// Whether the Markdown table has a row starting with `| name |`.
fn has_row(table: &str, name: &str) -> bool {
    let prefix: String = format!("| {name} |");

    table.lines().any(|line| line.starts_with(&prefix))
} // End of fn has_row.

/// Reads a text file.
fn read(path: &Path) -> Result<String, XtaskError> {
    std::fs::read_to_string(path).map_err(|source| XtaskError::Io {
        path: path.to_path_buf(),
        source,
    })
} // End of fn read.

/// Parses JSON text.
fn parse_json(text: &str, what: &str) -> Result<Value, XtaskError> {
    serde_json::from_str(text).map_err(|error| XtaskError::Metadata(format!("{what}: {error}")))
} // End of fn parse_json.

/// Turns a violation list into the check's result.
fn finish(check: &'static str, violations: Vec<String>) -> Result<(), XtaskError> {
    let has_violations = !violations.is_empty();

    if has_violations {
        return Err(XtaskError::Check { check, violations });
    } // End of if has_violations.

    println!("    {check}: ok");
    Ok(())
} // End of fn finish.

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "[workspace]\nmembers = []\n\n[workspace.dependencies]\n\
        # Workspace crates.\ncandor-core = { path = \"crates/candor-core\" }\n\
        clap = { version = \"4\" }\ntoml = \"1.2.3\"\n\n[workspace.lints.rust]\nunsafe = \"x\"\n";

    #[test]
    fn third_party_dependencies_skip_paths_comments_and_other_tables() {
        assert_eq!(third_party_dependencies(MANIFEST), vec!["clap", "toml"]);
    } // End of fn third_party_dependencies_skip_paths_comments_and_other_tables.

    #[test]
    fn rows_match_the_whole_crate_name() {
        let table = "| crate | x |\n| toml | a |\n| tracing-subscriber | b |\n";

        assert!(has_row(table, "toml"));
        assert!(has_row(table, "tracing-subscriber"));
        assert!(
            !has_row(table, "tracing"),
            "a longer name is not a row for a shorter one"
        );
    } // End of fn rows_match_the_whole_crate_name.
} // End of mod tests.
